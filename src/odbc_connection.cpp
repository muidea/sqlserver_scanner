#include "query_odbc_source_error.hpp"
#include "odbc_cancel_guard.hpp"
#include "odbc_connection.hpp"

#include "duckdb/common/helper.hpp"
#include "duckdb/common/types/uuid.hpp"
#include "duckdb/parser/column_list.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/storage/table_storage_info.hpp"

#include "odbc_parameter.hpp"
#include "odbc_types.hpp"
#include "sqlserver_temporal_utils.hpp"
#include "encoding_utils.hpp"
namespace duckdb {

static bool debug_odbc_print_queries = false;

static SQLRETURN SQLExecDirectWithFallback(SQLHSTMT stmt, const string &query) {
#ifdef _WIN32
	SQLRETURN retcode = SQLExecDirect(stmt, (SQLCHAR *)query.c_str(), SQL_NTS);
	if (SQL_SUCCEEDED(retcode)) {
		return retcode;
	}
	string query_gbk = UTF8ToGBK(query);
	if (query_gbk != query) {
		SQLFreeStmt(stmt, SQL_CLOSE);
		retcode = SQLExecDirect(stmt, (SQLCHAR *)query_gbk.c_str(), SQL_NTS);
	}
	return retcode;
#else
	return SQLExecDirect(stmt, (SQLCHAR *)query.c_str(), SQL_NTS);
#endif
}

static SQLRETURN SQLPrepareWithFallback(SQLHSTMT stmt, const string &query) {
#ifdef _WIN32
	SQLRETURN retcode = SQLPrepare(stmt, (SQLCHAR *)query.c_str(), SQL_NTS);
	if (SQL_SUCCEEDED(retcode)) {
		return retcode;
	}
	string query_gbk = UTF8ToGBK(query);
	if (query_gbk != query) {
		SQLFreeStmt(stmt, SQL_CLOSE);
		retcode = SQLPrepare(stmt, (SQLCHAR *)query_gbk.c_str(), SQL_NTS);
	}
	return retcode;
#else
	return SQLPrepare(stmt, (SQLCHAR *)query.c_str(), SQL_NTS);
#endif
}

ODBCConnection::ODBCConnection(shared_ptr<OwnedODBCConnection> connection_p, const std::string &dsn_p,
                               ODBCTypeConfig type_config_p)
    : connection(std::move(connection_p)), dsn(std::move(dsn_p)), type_config(std::move(type_config_p)) {
}

ODBCConnection::~ODBCConnection() {
	Close();
}

ODBCConnection::ODBCConnection(ODBCConnection &&other) noexcept {
	std::swap(connection, other.connection);
	std::swap(dsn, other.dsn);
	std::swap(type_config, other.type_config);
}

ODBCConnection &ODBCConnection::operator=(ODBCConnection &&other) noexcept {
	std::swap(connection, other.connection);
	std::swap(dsn, other.dsn);
	std::swap(type_config, other.type_config);
	return *this;
}

shared_ptr<ODBCConnection> ODBCConnection::Open(ODBCTypeConfig type_config, const string &connection_string) {
	SQLHENV env = SQL_NULL_HENV;
	SQLHDBC dbc = ODBCUtils::Connect(connection_string, env);
	auto owned_connection = make_shared_ptr<OwnedODBCConnection>(dbc, env);
	auto conn = make_shared_ptr<ODBCConnection>(std::move(owned_connection), connection_string, std::move(type_config));
	conn->ResetSessionTemporalSettings();
	return conn;
}

void ODBCConnection::ResetSessionTemporalSettings() {
	Execute(SQLSERVER_SESSION_TEMPORAL_SQL);
}

idx_t ODBCConnection::ODBCExecute(SQLHSTMT stmt, const string &query, vector<Value> params, bool streaming,
                                  bool has_deadline, std::chrono::steady_clock::time_point deadline,
                                  ClientContext *context) {
	if (ODBCConnection::DebugPrintQueries()) {
		Printer::Print(query + "\n");
	}

	lock_guard<std::recursive_mutex> l(query_lock);

	SQLRETURN retcode;

	if (!stmt) { // basic interface
		auto hdbc = GetConn();
		SQLHSTMT hstmt = SQL_NULL_HSTMT;
		retcode = SQLAllocHandle(SQL_HANDLE_STMT, hdbc, &hstmt);
		if (!SQL_SUCCEEDED(retcode)) {
			ThrowQueryODBCError(SQL_HANDLE_DBC, hdbc, GetConn(), "source_prepare", query, "sqlserver");
		}

		try {
			ODBCStatementCancelGuard cancel_guard(context, hstmt, has_deadline, deadline, "source_execute");
			cancel_guard.ThrowIfInterruptedOrTimedOut("source_prepare");
			retcode = SQLExecDirectWithFallback(hstmt, query);
			// FreeTDS returns SQL_NO_DATA for SET statements and 0-row DML without diagnostics.
			if (!SQL_SUCCEEDED(retcode) && retcode != SQL_NO_DATA) {
				cancel_guard.ThrowIfInterrupted();
				ThrowQueryODBCError(SQL_HANDLE_STMT, hstmt, GetConn(), "source_execute", query, "sqlserver");
			}
			cancel_guard.ThrowIfInterruptedOrTimedOut("source_execute");
		} catch (const std::exception &) {
			// 确保语句句柄被清理
			if (hstmt != SQL_NULL_HSTMT) {
				SQLFreeHandle(SQL_HANDLE_STMT, hstmt);
			}
			throw;
		}

		SQLFreeHandle(SQL_HANDLE_STMT, hstmt);
		return 0;
	}

	// prepared statement interface
	// 对于预编译语句接口，调用者负责清理语句句柄
	// 我们只需要确保在失败时抛出适当的异常

	if (context && context->IsInterrupted()) {
		throw InterruptException();
	}
	if (has_deadline) {
		auto now = std::chrono::steady_clock::now();
		if (now >= deadline) {
			throw Exception(ExceptionType::INTERRUPT, "ODBC query timed out during source_prepare");
		}
		auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
		uint32_t remaining_seconds = static_cast<uint32_t>((remaining_ms + 999) / 1000);
		if (remaining_seconds < 1) {
			remaining_seconds = 1;
		}
		retcode = SQLSetStmtAttr(stmt, SQL_ATTR_QUERY_TIMEOUT,
		                         reinterpret_cast<SQLPOINTER>(static_cast<uintptr_t>(remaining_seconds)), 0);
		if (!SQL_SUCCEEDED(retcode)) {
			ThrowQueryODBCError(SQL_HANDLE_STMT, stmt, GetConn(), "source_prepare", query, "sqlserver");
		}
	}

	ODBCStatementCancelGuard cancel_guard(context, stmt, has_deadline, deadline,
	                                      params.empty() ? "source_execute" : "source_prepare");
	cancel_guard.ThrowIfInterruptedOrTimedOut("source_prepare");

	// FreeTDS has a cursor-state bug for prepared statements that return
	// several variable-width columns (the next execution can expose values
	// from a different column). Queries without parameters do not need the
	// prepare path, so execute them directly on the same statement handle.
	if (params.empty()) {
		retcode = SQLExecDirectWithFallback(stmt, query);
		if (retcode == SQL_NO_DATA) {
			cancel_guard.ThrowIfInterruptedOrTimedOut("source_execute");
			return 0;
		}
	} else {
		retcode = SQLPrepareWithFallback(stmt, query);
	}
	if (!SQL_SUCCEEDED(retcode)) {
		cancel_guard.ThrowIfInterrupted();
		ThrowQueryODBCError(SQL_HANDLE_STMT, stmt, GetConn(), params.empty() ? "source_execute" : "source_prepare",
		                    query, "sqlserver");
	}
	cancel_guard.ThrowIfInterruptedOrTimedOut(params.empty() ? "source_execute" : "source_prepare");

	vector<ODBCParameter> odbc_params;
	if (params.empty()) {
		SQLLEN affected_rows = 0;
		retcode = SQLRowCount(stmt, &affected_rows);
		if (!SQL_SUCCEEDED(retcode)) {
			affected_rows = -1;
		}
		SQLSMALLINT num_cols = 0;
		cancel_guard.SetStage("source_num_result_cols");
		SQLRETURN col_ret = SQLNumResultCols(stmt, &num_cols);
		if (SQL_SUCCEEDED(col_ret) && num_cols > 0) {
			affected_rows = -1;
		}
		cancel_guard.ThrowIfInterruptedOrTimedOut("source_execute");
		return affected_rows >= 0 ? static_cast<idx_t>(affected_rows) : static_cast<idx_t>(-1);
	}
	if (params.size() > 0) {
		SQLSMALLINT param_count;
		retcode = SQLNumParams(stmt, &param_count);
		if (!SQL_SUCCEEDED(retcode)) {
			cancel_guard.ThrowIfInterrupted();
			ThrowQueryODBCError(SQL_HANDLE_STMT, stmt, GetConn(), "source_describe", query, "sqlserver");
		}

		if (param_count != params.size()) {
			throw IOException(
			    "Incorrect query parameters count specified, expected: %d, actual: %zu, ODBC query \"%s\"\n",
			    param_count, params.size(), query.c_str());
		}

		odbc_params.reserve(params.size());
		for (Value &dp : params) {
			ODBCParameter mp(query, std::move(dp));
			odbc_params.emplace_back(std::move(mp));
			ODBCParameter &mp_ref = odbc_params.back();
			SQLRETURN bind_ret = mp_ref.BindParameter(stmt, odbc_params.size());
			if (!SQL_SUCCEEDED(bind_ret)) {
				cancel_guard.ThrowIfInterrupted();
				ThrowQueryODBCError(SQL_HANDLE_STMT, stmt, GetConn(), "source_bind", query, "sqlserver");
			}
		}
	}

	cancel_guard.SetStage("source_execute");
	retcode = SQLExecute(stmt);
	if (retcode == SQL_NO_DATA) {
		cancel_guard.ThrowIfInterruptedOrTimedOut("source_execute");
		return 0;
	}
	if (!SQL_SUCCEEDED(retcode)) {
		cancel_guard.ThrowIfInterrupted();
		ThrowQueryODBCError(SQL_HANDLE_STMT, stmt, GetConn(), "source_execute", query, "sqlserver");
	}
	cancel_guard.ThrowIfInterruptedOrTimedOut("source_execute");

	SQLLEN affected_rows = 0;
	retcode = SQLRowCount(stmt, &affected_rows);
	if (!SQL_SUCCEEDED(retcode)) {
		// For SELECT queries, SQLRowCount should return -1
		affected_rows = -1;
	}

	// For ODBC, we need to be more careful:
	// - SELECT queries should return -1 (no affected rows)
	// - DML queries (INSERT, UPDATE, DELETE) return >= 0
	// But some ODBC drivers might return 0 for SELECT queries, so we need to check column count
	SQLSMALLINT num_cols = 0;
	cancel_guard.SetStage("source_num_result_cols");
	SQLRETURN col_ret = SQLNumResultCols(stmt, &num_cols);
	if (SQL_SUCCEEDED(col_ret) && num_cols > 0) {
		// This is a SELECT query, force affected_rows to -1
		affected_rows = -1;
	}
	cancel_guard.ThrowIfInterruptedOrTimedOut("source_execute");

	// Return -1 for SELECT queries (no affected rows), otherwise return the actual count
	return affected_rows >= 0 ? static_cast<idx_t>(affected_rows) : static_cast<idx_t>(-1);
}

unique_ptr<ODBCResult> ODBCConnection::QueryInternal(const string &query, vector<Value> params,
                                                     ODBCResultStreaming streaming,
                                                     ODBCConnectorInterface con_interface, uint32_t timeout_seconds,
                                                     ClientContext *context) {

	// 检查连接是否繁忙
	bool expected = false;
	if (!connection_busy.compare_exchange_strong(expected, true)) {
		throw IOException("ODBC connection is busy executing another query \"%s\"\n", query.c_str());
	}

	// 检查连接健康状态
	if (!CheckConnectionHealth()) {
		ReleaseConnection();
		throw IOException("ODBC connection is not healthy for query \"%s\"\n", query.c_str());
	}

	// 注意：我们不使用ConnectionBusyGuard，因为连接需要保持繁忙直到ODBCResult被销毁
	// 连接繁忙状态由ODBCResult在析构时释放

	// 使用递归互斥锁保护连接操作，防止多个查询同时使用同一个连接
	// 使用 recursive_mutex 允许同一线程重入，避免死锁
	lock_guard<std::recursive_mutex> l(query_lock);

	auto hdbc = GetConn();

	// 检查连接是否有效
	if (!hdbc) {
		ReleaseConnection();
		throw IOException("ODBC connection is not open for query \"%s\"\n", query.c_str());
	}

	// 检查连接状态
	SQLINTEGER conn_attr = SQL_CD_FALSE;
	SQLRETURN status_ret = SQLGetConnectAttr(hdbc, SQL_ATTR_CONNECTION_DEAD, &conn_attr, 0, nullptr);
	if (SQL_SUCCEEDED(status_ret) && conn_attr == SQL_CD_TRUE) {
		ReleaseConnection();
		throw IOException("ODBC connection is dead for query \"%s\"\n", query.c_str());
	}

	bool result_streaming = streaming == ODBCResultStreaming::ALLOW_STREAMING;
	bool basic_interface = con_interface == ODBCConnectorInterface::BASIC;
	const bool has_deadline = timeout_seconds > 0;
	const auto deadline = has_deadline ? (std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds))
	                                   : std::chrono::steady_clock::time_point {};

	if (basic_interface) {
		try {
			ODBCExecute(nullptr, query, params, result_streaming, has_deadline, deadline, context);
		} catch (...) {
			ReleaseConnection();
			throw;
		}
		// BASIC接口不创建ODBCResult，需要立即释放连接忙状态
		ReleaseConnection();
		return unique_ptr<ODBCResult>(nullptr);
	}

	SQLHSTMT hstmt = SQL_NULL_HSTMT;
	SQLRETURN retcode = SQLAllocHandle(SQL_HANDLE_STMT, hdbc, &hstmt);
	if (!SQL_SUCCEEDED(retcode)) {
		// 释放连接忙状态
		ReleaseConnection();
		ThrowQueryODBCError(SQL_HANDLE_DBC, hdbc, GetConn(), "source_prepare", query, "sqlserver");
	}

	idx_t affected_rows = 0;
	try {
		affected_rows = ODBCExecute(hstmt, query, params, result_streaming, has_deadline, deadline, context);
	} catch (const std::exception &) {
		// 执行失败，清理语句句柄
		if (hstmt != SQL_NULL_HSTMT) {
			SQLFreeHandle(SQL_HANDLE_STMT, hstmt);
		}
		// 释放连接忙状态
		ReleaseConnection();
		throw;
	}

	// Get number of result columns
	SQLSMALLINT num_cols = 0;
	try {
		ODBCStatementCancelGuard cancel_guard(context, hstmt, has_deadline, deadline, "source_num_result_cols");
		cancel_guard.ThrowIfInterruptedOrTimedOut("source_num_result_cols");
		retcode = SQLNumResultCols(hstmt, &num_cols);
		if (!SQL_SUCCEEDED(retcode)) {
			num_cols = 0;
		}
		cancel_guard.ThrowIfInterruptedOrTimedOut("source_num_result_cols");

		// For SELECT queries, affected_rows will be -1, but we still need to process the result set
		if (affected_rows == static_cast<idx_t>(-1) && num_cols == 0) {
			// Try to get column count again - some drivers might not set it immediately
			retcode = SQLNumResultCols(hstmt, &num_cols);
		}
		cancel_guard.ThrowIfInterruptedOrTimedOut("source_num_result_cols");
	} catch (const std::exception &) {
		// cancel_guard has already drained before freeing the statement handle.
		if (hstmt != SQL_NULL_HSTMT) {
			SQLFreeHandle(SQL_HANDLE_STMT, hstmt);
		}
		ReleaseConnection();
		throw;
	}

	try {
		if (context && context->IsInterrupted()) {
			throw InterruptException();
		}
		if (has_deadline && std::chrono::steady_clock::now() >= deadline) {
			throw IOException("ODBC query timed out during source_describe");
		}
		auto result = make_uniq<ODBCResult>(query, ODBCStatementPtr(hstmt, ODBCStatementDelete), type_config,
		                                    affected_rows, num_cols, shared_from_this(), streaming, context,
		                                    has_deadline, deadline);
		return result;
	} catch (const std::exception &e) {
		// ODBCStatementPtr already owns and releases hstmt if construction
		// fails. Freeing the raw handle here would be a double free.
		// 释放连接忙状态
		ReleaseConnection();
		throw;
	}
}

unique_ptr<ODBCResult> ODBCConnection::Query(const string &query, ODBCResultStreaming streaming,
                                             ClientContext *context) {
	return Query(query, vector<Value>(), streaming, context);
}

unique_ptr<ODBCResult> ODBCConnection::Query(const string &query, vector<Value> params, ODBCResultStreaming streaming,
                                             ClientContext *context) {
	return QueryInternal(query, params, streaming, ODBCConnectorInterface::PREPARED_STATEMENT, 0, context);
}

unique_ptr<ODBCResult> ODBCConnection::QueryWithTimeout(const string &query, ODBCResultStreaming streaming,
                                                        uint32_t timeout_seconds, ClientContext *context) {
	if (timeout_seconds == 0) {
		throw InvalidInputException("ODBC query timeout must be greater than zero");
	}
	return QueryInternal(query, vector<Value>(), streaming, ODBCConnectorInterface::PREPARED_STATEMENT, timeout_seconds,
	                     context);
}

static string StripTrailingSemicolonsSQLServer(const string &sql) {
	string stripped = sql;
	StringUtil::RTrim(stripped);
	while (!stripped.empty() && stripped.back() == ';') {
		stripped.pop_back();
		StringUtil::RTrim(stripped);
	}
	return stripped;
}

void ODBCConnection::DescribeQuery(const string &query, vector<string> &names, vector<LogicalType> &types,
                                   ClientContext *context) {
	names.clear();
	types.clear();
	bool expected = false;
	if (!connection_busy.compare_exchange_strong(expected, true)) {
		throw IOException("ODBC connection is busy executing another query \"%s\"\n", query.c_str());
	}
	bool fallback_zero_row = false;
	try {
		if (!CheckConnectionHealth()) {
			throw IOException("ODBC connection is not healthy for query \"%s\"\n", query.c_str());
		}
		lock_guard<std::recursive_mutex> l(query_lock);
		auto hdbc = GetConn();
		if (!hdbc) {
			throw IOException("ODBC connection is not open for query \"%s\"\n", query.c_str());
		}
		ODBCStatementPtr statement(nullptr, ODBCStatementDelete);
		SQLHSTMT hstmt = SQL_NULL_HSTMT;
		SQLRETURN retcode = SQLAllocHandle(SQL_HANDLE_STMT, hdbc, &hstmt);
		statement.reset(hstmt);
		if (!SQL_SUCCEEDED(retcode)) {
			ThrowQueryODBCError(SQL_HANDLE_DBC, hdbc, hdbc, "source_prepare", query, "sqlserver");
		}
		{
			// Ensure cancel_guard drains any in-flight SQLCancelHandle before
			// statement.reset() frees the ODBC statement handle.
			ODBCStatementCancelGuard cancel_guard(context, statement.get(), false,
			                                      std::chrono::steady_clock::time_point {}, "source_prepare");
			cancel_guard.ThrowIfInterruptedOrTimedOut("source_prepare");
			retcode = SQLPrepareWithFallback(statement.get(), query);
			if (!SQL_SUCCEEDED(retcode)) {
				cancel_guard.ThrowIfInterrupted();
				ThrowQueryODBCError(SQL_HANDLE_STMT, statement.get(), hdbc, "source_prepare", query, "sqlserver");
			}
			cancel_guard.ThrowIfInterrupted();
			SQLSMALLINT num_cols = 0;
			cancel_guard.SetStage("source_num_result_cols");
			retcode = SQLNumResultCols(statement.get(), &num_cols);
			cancel_guard.ThrowIfInterrupted();
			if (!SQL_SUCCEEDED(retcode) || num_cols <= 0) {
				fallback_zero_row = true;
			} else {
				cancel_guard.SetStage("source_describe");
				for (SQLSMALLINT i = 0; i < num_cols; i++) {
					cancel_guard.ThrowIfInterrupted();
					SQLCHAR col_name[256] = {};
					SQLCHAR type_name_buf[256] = {};
					SQLSMALLINT name_len = 0, data_type = 0, decimal_digits = 0, nullable = 0, type_name_len = 0;
					SQLULEN column_size = 0;
					SQLLEN unused_attr = 0;
					retcode = SQLDescribeCol(statement.get(), i + 1, col_name, sizeof(col_name), &name_len, &data_type,
					                         &column_size, &decimal_digits, &nullable);
					if (!SQL_SUCCEEDED(retcode)) {
						cancel_guard.ThrowIfInterrupted();
						ThrowQueryODBCError(SQL_HANDLE_STMT, statement.get(), hdbc, "source_describe", query, "sqlserver");
					}
					string type_name;
					if (SQL_SUCCEEDED(SQLColAttribute(statement.get(), i + 1, SQL_DESC_TYPE_NAME, type_name_buf,
					                                  sizeof(type_name_buf), &type_name_len, &unused_attr)) &&
					    type_name_len > 0) {
						type_name.assign(reinterpret_cast<char *>(type_name_buf), type_name_len);
					}
					names.emplace_back(reinterpret_cast<char *>(col_name), name_len > 0 ? name_len : 0);
					types.push_back(
					    ODBCTypes::ODBCToLogicalType(type_config, data_type, column_size, decimal_digits, type_name));
				}
			}
		}
		statement.reset();
		ReleaseConnection();
	} catch (...) {
		ReleaseConnection();
		throw;
	}
	if (fallback_zero_row) {
		auto stripped = StripTrailingSemicolonsSQLServer(query);
		auto desc_sql = "SELECT * FROM (" + stripped + ") AS fqe_desc WHERE 1=0";
		auto res = Query(desc_sql, ODBCResultStreaming::FORCE_MATERIALIZATION, context);
		for (auto &field : res->Fields()) {
			names.push_back(field.name);
			types.push_back(field.duckdb_type);
		}
	}
}

void ODBCConnection::Execute(const string &query) {
	Execute(query, vector<Value>());
}

void ODBCConnection::Execute(const string &query, vector<Value> params) {
	ODBCConnectorInterface con_interface =
	    params.size() > 0 ? ODBCConnectorInterface::PREPARED_STATEMENT : ODBCConnectorInterface::BASIC;
	QueryInternal(query, std::move(params), ODBCResultStreaming::FORCE_MATERIALIZATION, con_interface);
}

bool ODBCConnection::IsOpen() {
	return connection.get();
}

void ODBCConnection::Close() {
	if (!IsOpen()) {
		return;
	}
	connection = nullptr;
}

bool ODBCConnection::CheckConnectionHealth() {
	if (!IsOpen()) {
		return false;
	}

	auto hdbc = GetConn();
	SQLINTEGER conn_attr = SQL_CD_FALSE;
	SQLRETURN retcode = SQLGetConnectAttr(hdbc, SQL_ATTR_CONNECTION_DEAD, &conn_attr, 0, nullptr);

	if (!SQL_SUCCEEDED(retcode)) {
		// SQL_ATTR_CONNECTION_DEAD is optional in some ODBC drivers.
		return true;
	}

	return (conn_attr == SQL_CD_FALSE);
}

void ODBCConnection::DebugSetPrintQueries(bool print) {
	debug_odbc_print_queries = print;
}

bool ODBCConnection::DebugPrintQueries() {
	return debug_odbc_print_queries;
}

void ODBCConnection::ReleaseConnection() {
	// 使用原子操作确保幂等性和线程安全
	bool expected = true;
	connection_busy.compare_exchange_strong(expected, false);
}

} // namespace duckdb
