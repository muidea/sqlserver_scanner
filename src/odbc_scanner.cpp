#include "duckdb.hpp"
#include "odbc_scanner.hpp"
#include "fqe_fetch_metrics.hpp"
#include "odbc_utils.hpp"
#include "odbc_filter_pushdown.hpp"
#include "storage/odbc_catalog.hpp"
#include "storage/odbc_transaction.hpp"
#include "storage/odbc_connection_pool.hpp"
#include "storage/odbc_table_set.hpp"
#include "sqlserver_temporal_utils.hpp"
#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/timestamp.hpp"
#include "duckdb/execution/expression_executor.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_reference_expression.hpp"
#include <thread>
#include <mutex>

namespace duckdb {

// Some SQL Server ODBC drivers keep process-global cursor/diagnostic state.
// Serialize the dedicated relational metadata ABI across all DuckDB wrappers;
// ordinary table scans remain independently pooled.  The lock is held only
// through bind-time result materialization, after which the statement is
// released by ODBCResult before the connection is reusable.
static std::mutex relational_metadata_mutex;

struct ODBCGlobalState;

struct ODBCLocalState : public LocalTableFunctionState {
	ODBCPoolConnection pool_connection;
	shared_ptr<ODBCConnection> connection;
	unique_ptr<ODBCResult> result;
};

struct ODBCGlobalState : public GlobalTableFunctionState {
	explicit ODBCGlobalState(unique_ptr<ODBCResult> result_p, unique_ptr<Expression> local_filter_expr_p = nullptr,
	                         unique_ptr<ExpressionExecutor> local_filter_executor_p = nullptr)
	    : result(std::move(result_p)), local_filter_expr(std::move(local_filter_expr_p)),
	      local_filter_executor(std::move(local_filter_executor_p)) {
	}

	unique_ptr<ODBCResult> result;
	unique_ptr<Expression> local_filter_expr;
	unique_ptr<ExpressionExecutor> local_filter_executor;

	idx_t MaxThreads() const override {
		return 1;
	}
};

static bool TryCastDateTimeOffsetVector(Vector &res_vec, Vector &output_vec, idx_t count, string &error) {
	if (res_vec.GetType().id() != LogicalTypeId::VARCHAR || output_vec.GetType().id() != LogicalTypeId::TIMESTAMP_TZ) {
		return false;
	}
	auto src = FlatVector::GetData<string_t>(res_vec);
	auto dst = FlatVector::GetDataMutable<timestamp_tz_t>(output_vec);
	for (idx_t r = 0; r < count; r++) {
		if (FlatVector::IsNull(res_vec, r)) {
			FlatVector::SetNull(output_vec, r, true);
			continue;
		}
		auto s = src[r];
		string raw(s.GetData(), s.GetSize());
		timestamp_tz_t parsed_tz;
		if (!ParseSQLServerTimestampTZText(raw, parsed_tz)) {
			error = StringUtil::Format("invalid timestamp field format: \"%s\"", raw);
			return false;
		}
		dst[r] = parsed_tz;
	}
	error.clear();
	return true;
}

static unique_ptr<FunctionData> ODBCBind(ClientContext &context, TableFunctionBindInput &input,
                                         vector<LogicalType> &return_types, vector<Identifier> &names) {
	throw InternalException("ODBCBind");
}

static unique_ptr<GlobalTableFunctionState> ODBCInitGlobalState(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind_data = input.bind_data->Cast<ODBCBindData>();
	auto &filter_names = bind_data.remote_names.empty() ? bind_data.names : bind_data.remote_names;
	auto pushdown = ODBCFilterPushdown::TransformFiltersWithFallback(input.column_ids, input.filters, filter_names,
	                                                                   bind_data.remote_type_names);
	bool has_multi_col_filters = input.filters && input.filters->HasMultiColumnFilters();

	// generate the SELECT statement
	string select;
	select += "SELECT ";

	// For SQL Server, TOP clause must come immediately after SELECT
	if (!bind_data.limit.empty() && pushdown.unpushed_filter_columns.empty() && !has_multi_col_filters) {
		select += "TOP " + bind_data.limit + " ";
	}

	for (idx_t c = 0; c < input.column_ids.size(); c++) {
		if (c > 0) {
			select += ", ";
		}
		if (input.column_ids[c] == COLUMN_IDENTIFIER_ROW_ID) {
			select += "NULL";
		} else {
			auto column_id = input.column_ids[c];
			string col_name;
			if (column_id < bind_data.remote_names.size()) {
				col_name = bind_data.remote_names[column_id];
			} else {
				auto &col = bind_data.table.GetColumn(LogicalIndex(column_id));
				col_name = col.GetName().GetIdentifierName();
			}
			select += ODBCUtils::WriteIdentifier(col_name);
		}
	}
	select += " FROM ";
	select += ODBCUtils::WriteIdentifier(bind_data.table.schema.name.GetIdentifierName());
	select += ".";
	select += ODBCUtils::WriteIdentifier(bind_data.table.name.GetIdentifierName());
	if (!pushdown.where_clause.empty()) {
		select += " WHERE " + pushdown.where_clause;
	}

	// run the query
	auto &transaction = ODBCTransaction::Get(context, bind_data.table.catalog);
	auto &con = transaction.GetConnection();

	auto query_result = con.Query(select, bind_data.streaming, &context);

	// 检查查询结果是否为空
	if (!query_result) {
		throw InternalException("ODBCInitGlobalState: Query returned null result for table %s.%s",
		                        bind_data.table.schema.name.c_str(), bind_data.table.name.c_str());
	}

	unique_ptr<Expression> local_filter_expr;
	unique_ptr<ExpressionExecutor> local_filter_executor;
	if ((!pushdown.unpushed_filter_columns.empty() || has_multi_col_filters) && input.filters) {
		vector<unique_ptr<Expression>> local_exprs;
		for (auto filter_col_idx : pushdown.unpushed_filter_columns) {
			if (filter_col_idx >= input.column_ids.size()) {
				continue;
			}
			auto filter_ptr = input.filters->TryGetFilterByColumnIndex(ProjectionIndex(filter_col_idx));
			if (!filter_ptr) {
				continue;
			}
			auto col_id = input.column_ids[filter_col_idx];
			if (col_id == COLUMN_IDENTIFIER_ROW_ID) {
				continue;
			}
			auto col_type = col_id < bind_data.types.size() ? bind_data.types[col_id]
			                                                : bind_data.table.GetColumn(LogicalIndex(col_id)).GetType();
			auto col_ref = make_uniq<BoundReferenceExpression>(col_type, filter_col_idx);
			auto expr = filter_ptr->ToExpression(*col_ref);
			if (expr) {
				local_exprs.push_back(std::move(expr));
			}
		}
		if (!local_exprs.empty()) {
			local_filter_expr =
			    BoundConjunctionExpression::Create(ExpressionType::CONJUNCTION_AND, std::move(local_exprs));
		}
		if (local_filter_expr) {
			local_filter_executor = make_uniq<ExpressionExecutor>(context, *local_filter_expr);
		}
	}

	return make_uniq<ODBCGlobalState>(std::move(query_result), std::move(local_filter_expr),
	                                  std::move(local_filter_executor));
}

static unique_ptr<LocalTableFunctionState> ODBCInitLocalState(ExecutionContext &context, TableFunctionInitInput &input,
                                                              GlobalTableFunctionState *global_state) {
	return make_uniq<ODBCLocalState>();
}

static void ODBCScan(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &gstate = data.global_state->Cast<ODBCGlobalState>();

	if (!gstate.result) {
		throw InternalException("ODBCScan: result pointer is null");
	}

	while (true) {
		DataChunk &res_chunk = gstate.result->NextChunk(&context);

		// 空结果集，设置输出为空
		if (res_chunk.size() == 0) {
			output.SetChildCardinality(0);
			return;
		}
		FQERecordFetchMetrics(context, "fqe_sqlserver_fetch_metrics", res_chunk);

		// 没有列的结果集，设置输出为空
		if (res_chunk.ColumnCount() == 0) {
			output.SetChildCardinality(0);
			return;
		}

		// 检查列数匹配
		if (output.ColumnCount() != res_chunk.ColumnCount()) {
			throw InternalException("ODBCScan: column count mismatch. Output has %lu columns, result has %lu columns",
			                        output.ColumnCount(), res_chunk.ColumnCount());
		}

		string error;
		for (idx_t c = 0; c < output.ColumnCount(); c++) {
			Vector &output_vec = output.data[c];
			Vector &res_vec = res_chunk.data[c];
			error.clear();

			// 检查向量有效性
			if (output_vec.GetType().id() == LogicalTypeId::INVALID) {
				throw InternalException("ODBCScan: output vector %lu has invalid type", c);
			}
			if (res_vec.GetType().id() == LogicalTypeId::INVALID) {
				throw InternalException("ODBCScan: result vector %lu has invalid type", c);
			}

			if (res_vec.GetType() == output_vec.GetType()) {
				// A same-type TryCast is DuckDB's NopCast and only references the
				// source vector. Materialized ODBC chunks are owned by the function
				// state, so the output must receive an independent copy.
				VectorOperations::Copy(res_vec, output_vec, res_chunk.size(), 0, 0);
			} else if (res_vec.GetType().id() == LogicalTypeId::VARCHAR &&
			           output_vec.GetType().id() == LogicalTypeId::TIMESTAMP_TZ) {
				TryCastDateTimeOffsetVector(res_vec, output_vec, res_chunk.size(), error);
			} else if ((res_vec.GetType().id() == LogicalTypeId::TIMESTAMP &&
			            output_vec.GetType().id() == LogicalTypeId::TIMESTAMP_TZ) ||
			           (res_vec.GetType().id() == LogicalTypeId::TIMESTAMP_TZ &&
			            output_vec.GetType().id() == LogicalTypeId::TIMESTAMP)) {
				throw BinderException(
				    "Refusing implicit session-timezone cast between TIMESTAMP and TIMESTAMP WITH TIME ZONE in SQL "
				    "Server scan");
			} else {
				VectorOperations::TryCast(context, res_vec, output_vec, res_chunk.size(), &error);
			}

			// throw an error in case of TryCast fails
			if (!error.empty()) {
				throw BinderException(error);
			}
		}
		output.SetChildCardinality(res_chunk.size());

		if (!gstate.local_filter_executor) {
			return;
		}
		SelectionVector sel(output.size());
		idx_t match_count = gstate.local_filter_executor->SelectExpression(output, sel);
		if (match_count == 0) {
			output.Reset();
			output.SetChildCardinality(0);
			continue;
		}
		if (match_count < output.size()) {
			output.Slice(sel, match_count);
			output.SetChildCardinality(match_count);
		}
		return;
	}
}

static InsertionOrderPreservingMap<string> ODBCScanToString(TableFunctionToStringInput &input) {
	InsertionOrderPreservingMap<string> result;
	auto &bind_data = input.bind_data->Cast<ODBCBindData>();
	result["Table"] = bind_data.table.name.GetIdentifierName();
	return result;
}

static void ODBCScanSerialize(Serializer &serializer, const optional_ptr<FunctionData> bind_data_p,
                              const BoundTableFunction &function) {
	throw NotImplementedException("ODBCScanSerialize");
}

static unique_ptr<FunctionData> ODBCScanDeserialize(Deserializer &deserializer, BoundTableFunction &function) {
	throw NotImplementedException("ODBCScanDeserialize");
}

static optional_ptr<TableCatalogEntry> ODBCGetTableEntry(optional_ptr<const FunctionData> bind_data_p) {
	auto &bind_data = bind_data_p->Cast<ODBCBindData>();
	return &bind_data.table;
}

static BindInfo ODBCGetBindInfo(TableFunctionGetBindInfoInput &input) {
	return BindInfo(ScanType::EXTERNAL);
}

ODBCScanFunction::ODBCScanFunction()
    : TableFunction("sqlserver_scan", {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR}, ODBCScan,
                    ODBCBind, ODBCInitGlobalState, ODBCInitLocalState) {
	to_string = ODBCScanToString;
	serialize = ODBCScanSerialize;
	deserialize = ODBCScanDeserialize;
	get_bind_info = ODBCGetBindInfo;
	get_table_entry = ODBCGetTableEntry;
	projection_pushdown = true;
}

//===--------------------------------------------------------------------===//
// ODBC Query
//===--------------------------------------------------------------------===//
static void ValidateSQLServerReadOnlyQuery(const string &sql) {
	vector<string> tokens;
	string token;
	bool single_quote = false;
	bool double_quote = false;
	bool bracket_identifier = false;
	bool line_comment = false;
	bool block_comment = false;
	idx_t statement_terminators = 0;

	auto flush_token = [&]() {
		if (!token.empty()) {
			tokens.push_back(StringUtil::Lower(token));
			token.clear();
		}
	};
	for (idx_t i = 0; i < sql.size(); i++) {
		auto ch = sql[i];
		auto next = i + 1 < sql.size() ? sql[i + 1] : '\0';
		if (line_comment) {
			if (ch == '\n') {
				line_comment = false;
			}
			continue;
		}
		if (block_comment) {
			if (ch == '*' && next == '/') {
				block_comment = false;
				i++;
			}
			continue;
		}
		if (single_quote) {
			if (ch == '\'' && next == '\'') {
				i++;
			} else if (ch == '\'') {
				single_quote = false;
			}
			continue;
		}
		if (double_quote) {
			if (ch == '"' && next == '"') {
				i++;
			} else if (ch == '"') {
				double_quote = false;
			}
			continue;
		}
		if (bracket_identifier) {
			if (ch == ']' && next == ']') {
				i++;
			} else if (ch == ']') {
				bracket_identifier = false;
			}
			continue;
		}
		if (ch == '-' && next == '-') {
			flush_token();
			line_comment = true;
			i++;
		} else if (ch == '/' && next == '*') {
			flush_token();
			block_comment = true;
			i++;
		} else if (ch == '\'') {
			flush_token();
			single_quote = true;
		} else if (ch == '"') {
			flush_token();
			double_quote = true;
		} else if (ch == '[') {
			flush_token();
			bracket_identifier = true;
		} else if (ch == ';') {
			flush_token();
			statement_terminators++;
		} else if (StringUtil::CharacterIsAlphaNumeric(ch) || ch == '_') {
			token += ch;
		} else {
			flush_token();
		}
	}
	flush_token();

	if (single_quote || double_quote || bracket_identifier || block_comment) {
		throw PermissionException("sqlserver_query contains an unterminated literal, identifier, or comment");
	}
	if (tokens.empty() || (tokens[0] != "select" && tokens[0] != "with")) {
		throw PermissionException("sqlserver_query only accepts SELECT or WITH queries");
	}
	auto trimmed_sql = sql;
	StringUtil::Trim(trimmed_sql);
	if (statement_terminators > 1 || (statement_terminators == 1 && !StringUtil::EndsWith(trimmed_sql, ";"))) {
		throw PermissionException("sqlserver_query accepts exactly one read-only statement");
	}
	unordered_set<string> forbidden = {"insert", "update", "delete",   "merge", "exec",   "execute", "create",
	                                   "alter",  "drop",   "truncate", "grant", "revoke", "deny",    "use"};
	for (auto &entry : tokens) {
		if (forbidden.find(entry) != forbidden.end()) {
			throw PermissionException("sqlserver_query only accepts read-only queries");
		}
	}
}

static unique_ptr<FunctionData> ODBCQueryBind(ClientContext &context, TableFunctionBindInput &input,
                                              vector<LogicalType> &return_types, vector<Identifier> &names) {
	if (input.inputs[0].IsNull() || input.inputs[1].IsNull()) {
		throw BinderException("Parameters to sqlserver_query cannot be NULL");
	}

	// look up the database to query
	auto db_name = input.inputs[0].GetValue<string>();
	auto &db_manager = DatabaseManager::Get(context);
	auto db = db_manager.GetDatabase(context, Identifier(db_name));
	if (!db) {
		throw BinderException("Failed to find attached database \"%s\" referenced in sqlserver_query", db_name);
	}
	auto &catalog = db->GetCatalog();
	if (catalog.GetCatalogType() != "sqlserver") {
		throw BinderException("Attached database \"%s\" does not refer to a SQL Server database", db_name);
	}
	auto &transaction = ODBCTransaction::Get(context, catalog);
	auto sql = input.inputs[1].GetValue<string>();
	ValidateSQLServerReadOnlyQuery(sql);

	vector<Value> params;
	auto params_it = input.named_parameters.find("params");
	if (params_it != input.named_parameters.end()) {
		Value &struct_val = params_it->second;
		if (struct_val.IsNull()) {
			throw BinderException("Parameters to sqlserver_query cannot be NULL");
		}
		if (struct_val.type().id() != LogicalTypeId::STRUCT) {
			throw BinderException("Query parameters must be specified in a STRUCT");
		}
		params = StructValue::GetChildren(struct_val);
	}

	if (params.empty()) {
		vector<string> desc_names;
		transaction.GetConnection().DescribeQuery(sql, desc_names, return_types, &context);
		for (auto &col_name : desc_names) {
			names.emplace_back(col_name);
		}
		if (return_types.empty()) {
			throw InvalidInputException("Failed to fetch return types for query '%s'", sql);
		}
		return make_uniq<ODBCQueryBindData>(catalog, nullptr, std::move(sql));
	}

	auto result = transaction.GetConnection().Query(sql, std::move(params), ODBCResultStreaming::FORCE_MATERIALIZATION,
	                                                &context);
	for (auto &field : result->Fields()) {
		names.emplace_back(field.name);
		return_types.push_back(field.duckdb_type);
	}
	if (return_types.empty()) {
		throw InvalidInputException("Failed to fetch return types for query '%s'", sql);
	}
	return make_uniq<ODBCQueryBindData>(catalog, std::move(result), std::move(sql));
}

static unique_ptr<GlobalTableFunctionState> ODBCQueryInitGlobalState(ClientContext &context,
                                                                     TableFunctionInitInput &input) {
	auto &bind_data = input.bind_data->CastNoConst<ODBCQueryBindData>();
	unique_ptr<ODBCResult> odbc_result;
	if (bind_data.result) {
		odbc_result = std::move(bind_data.result);
	} else {
		auto &transaction = ODBCTransaction::Get(context, bind_data.catalog);
		auto streaming = bind_data.streaming == ODBCResultStreaming::ALLOW_STREAMING
		                     ? ODBCResultStreaming::ALLOW_STREAMING
		                     : ODBCResultStreaming::FORCE_MATERIALIZATION;
		odbc_result = transaction.GetConnection().Query(bind_data.query, streaming, &context);
	}

	return make_uniq<ODBCGlobalState>(std::move(odbc_result));
}

ODBCQueryFunction::ODBCQueryFunction()
    : TableFunction("sqlserver_query", {LogicalType::VARCHAR, LogicalType::VARCHAR}, ODBCScan, ODBCQueryBind,
                    ODBCQueryInitGlobalState, ODBCInitLocalState) {
	serialize = ODBCScanSerialize;
	deserialize = ODBCScanDeserialize;
	GetSignature().WithTypedKwargs("options", [](TypedKwargs &options) { options.Add("params", LogicalType::ANY); });
}

//===--------------------------------------------------------------------===//
// SQL Server relational metadata
//===--------------------------------------------------------------------===//
static string SQLServerMetadataLiteral(const string &value) {
	return "'" + StringUtil::Replace(value, "'", "''") + "'";
}

static string SQLServerMetadataScope(const string &schema, const vector<string> &tables, bool legacy) {
	auto schema_column = legacy ? "USER_NAME(t.uid)" : "s.name";
	auto condition =
	    schema.empty() ? string() : " AND " + string(schema_column) + "=N" + SQLServerMetadataLiteral(schema);
	if (!tables.empty()) {
		condition += " AND t.name COLLATE Latin1_General_BIN IN (";
		for (idx_t i = 0; i < tables.size(); i++) {
			if (i)
				condition += ",";
			condition += "N" + SQLServerMetadataLiteral(tables[i]);
		}
		condition += ")";
	}
	return condition;
}

static string SQLServerLegacyRelationalMetadataSQL(const string &category, const string &schema,
                                                   const vector<string> &tables) {
	auto condition = SQLServerMetadataScope(schema, tables, true);
	if (category == "columnProperties") {
		return R"SQL(SELECT CAST(USER_NAME(t.uid) AS varchar(256)),CAST(t.name AS varchar(256)),CAST(c.name AS varchar(256)),CAST(c.colid AS varchar(20)),CAST(CASE WHEN c.isnullable=1 THEN 1 ELSE 0 END AS varchar(5)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST(ty.name AS varchar(256))
FROM sysobjects t JOIN syscolumns c ON c.id=t.id JOIN systypes ty ON ty.xusertype=c.xusertype
WHERE t.xtype IN ('U','V') AND OBJECTPROPERTY(t.id, 'IsMSShipped')=0)SQL" +
		       condition + " ORDER BY 1,2,c.colid";
	}
	if (category == "indexes") {
		return R"SQL(SELECT CAST(USER_NAME(t.uid) AS varchar(256)),CAST(t.name AS varchar(256)),CAST(i.id AS varchar(30))+':'+CAST(i.indid AS varchar(20)),CAST(i.name AS varchar(256)),CAST(CASE WHEN (i.status & 16)<>0 THEN 'CLUSTERED' ELSE 'NONCLUSTERED' END AS varchar(64)),CAST(CASE WHEN (i.status & 2)<>0 THEN 1 ELSE 0 END AS varchar(5)),CAST(CASE WHEN (i.status & 2048)<>0 THEN 1 ELSE 0 END AS varchar(5)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST(k.keyno AS varchar(20)),CAST(k.keyno AS varchar(20)),CAST('' AS varchar(1)),CAST(c.name AS varchar(256)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST('' AS varchar(1))
FROM sysindexes i JOIN sysobjects t ON t.id=i.id JOIN sysindexkeys k ON k.id=i.id AND k.indid=i.indid AND k.keyno>0 JOIN syscolumns c ON c.id=k.id AND c.colid=k.colid
WHERE t.xtype IN ('U','V') AND OBJECTPROPERTY(t.id, 'IsMSShipped')=0 AND i.indid>0)SQL" +
		       condition + " ORDER BY 1,2,i.indid,k.keyno";
	}
	if (category == "constraints") {
		return R"SQL(SELECT CAST(USER_NAME(t.uid) AS varchar(256)),CAST(t.name AS varchar(256)),CAST(i.id AS varchar(30))+':'+CAST(i.indid AS varchar(20)),CAST(i.name AS varchar(256)),CAST('PK' AS varchar(5)),CAST(k.keyno AS varchar(20)),CAST(c.name AS varchar(256)),CAST('' AS varchar(256)),CAST('' AS varchar(256)),CAST('' AS varchar(256)),CAST('' AS varchar(64)),CAST('' AS varchar(64)),CAST('' AS varchar(8000)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST(i.id AS varchar(30))+':'+CAST(i.indid AS varchar(20))
FROM sysindexes i JOIN sysobjects t ON t.id=i.id JOIN sysindexkeys k ON k.id=i.id AND k.indid=i.indid AND k.keyno>0 JOIN syscolumns c ON c.id=k.id AND c.colid=k.colid
WHERE t.xtype IN ('U','V') AND OBJECTPROPERTY(t.id, 'IsMSShipped')=0 AND i.indid>0 AND (i.status & 2048)<>0)SQL" +
		       condition + R"SQL(
UNION ALL
SELECT CAST(USER_NAME(t.uid) AS varchar(256)),CAST(t.name AS varchar(256)),CAST(fk.constid AS varchar(30)),CAST(o.name AS varchar(256)),CAST('F' AS varchar(5)),CAST(fk.keyno AS varchar(20)),CAST(pc.name AS varchar(256)),CAST(USER_NAME(rt.uid) AS varchar(256)),CAST(rt.name AS varchar(256)),CAST(rc.name AS varchar(256)),CAST('' AS varchar(64)),CAST('' AS varchar(64)),CAST('' AS varchar(8000)),CAST('' AS varchar(1)),CAST('' AS varchar(1)),CAST('' AS varchar(64))
FROM sysforeignkeys fk JOIN sysobjects t ON t.id=fk.fkeyid JOIN sysobjects rt ON rt.id=fk.rkeyid JOIN sysobjects o ON o.id=fk.constid JOIN syscolumns pc ON pc.id=fk.fkeyid AND pc.colid=fk.fkey JOIN syscolumns rc ON rc.id=fk.rkeyid AND rc.colid=fk.rkey
WHERE t.xtype IN ('U','V') AND OBJECTPROPERTY(t.id, 'IsMSShipped')=0)SQL" +
		       condition + " ORDER BY 1,2,3,6";
	}
	throw InvalidInputException("Unsupported sqlserver_relational_metadata category \"%s\"", category);
}

static string SQLServerCapabilitiesProbeSQL() {
	return "SELECT CAST(CASE WHEN OBJECT_ID('sys.objects') IS NOT NULL AND OBJECT_ID('sys.schemas') IS NOT NULL AND OBJECT_ID('sys.columns') IS NOT NULL AND OBJECT_ID('sys.default_constraints') IS NOT NULL AND OBJECT_ID('sys.identity_columns') IS NOT NULL AND OBJECT_ID('sys.computed_columns') IS NOT NULL AND OBJECT_ID('sys.key_constraints') IS NOT NULL AND OBJECT_ID('sys.foreign_keys') IS NOT NULL AND OBJECT_ID('sys.check_constraints') IS NOT NULL AND OBJECT_ID('sys.indexes') IS NOT NULL AND OBJECT_ID('sys.index_columns') IS NOT NULL AND COL_LENGTH('sys.indexes', 'filter_definition') IS NOT NULL AND COL_LENGTH('sys.index_columns', 'is_included_column') IS NOT NULL THEN 1 ELSE 0 END AS varchar(5)) AS modern_catalog_supported";
}

static string SQLServerRelationalMetadataSQL(const string &category, const string &schema, bool legacy,
                                             const vector<string> &tables) {
	if (legacy) {
		return SQLServerLegacyRelationalMetadataSQL(category, schema, tables);
	}
	auto condition = SQLServerMetadataScope(schema, tables, false);
	if (category == "capabilities") {
		return SQLServerCapabilitiesProbeSQL();
	}
	if (category == "columnProperties") {
		return R"SQL(SELECT CAST(s.name AS varchar(256)) AS schema_name,CAST(t.name AS varchar(256)) AS table_name,CAST(c.name AS varchar(256)) AS column_name,CAST(c.column_id AS varchar(20)) AS column_id,CAST(c.is_nullable AS varchar(5)) AS is_nullable,CAST(COALESCE(dc.definition,'') AS varchar(max)) AS default_definition,CAST(c.is_identity AS varchar(5)) AS is_identity,COALESCE(CAST(ic.seed_value AS varchar(128)),'') AS identity_seed,COALESCE(CAST(ic.increment_value AS varchar(128)),'') AS identity_increment,CAST(c.is_computed AS varchar(5)) AS is_computed,CAST(COALESCE(cc.definition,'') AS varchar(max)) AS computed_definition,CAST(ty.name AS varchar(256)) AS type_name
FROM sys.objects t JOIN sys.schemas s ON s.schema_id=t.schema_id JOIN sys.columns c ON c.object_id=t.object_id JOIN sys.types ty ON ty.user_type_id=c.user_type_id LEFT JOIN sys.default_constraints dc ON dc.object_id=c.default_object_id LEFT JOIN sys.identity_columns ic ON ic.object_id=c.object_id AND ic.column_id=c.column_id LEFT JOIN sys.computed_columns cc ON cc.object_id=c.object_id AND cc.column_id=c.column_id
WHERE t.is_ms_shipped=0 AND t.type IN ('U','V'))SQL" +
		       condition + " ORDER BY s.name,t.name,c.column_id";
	}
	if (category == "constraints") {
		return R"SQL(SELECT CAST(s.name AS varchar(256)) AS schema_name,CAST(t.name AS varchar(256)) AS table_name,CAST(kc.object_id AS varchar(30)) AS constraint_id,CAST(kc.name AS varchar(256)) AS constraint_name,CAST(kc.type AS varchar(5)) AS constraint_type,CAST(ic.key_ordinal AS varchar(20)) AS column_ordinal,CAST(c.name AS varchar(256)) AS column_name,CAST('' AS varchar(256)) AS referenced_schema,CAST('' AS varchar(256)) AS referenced_table,CAST('' AS varchar(256)) AS referenced_column,CAST('' AS varchar(64)) AS update_action,CAST('' AS varchar(64)) AS delete_action,CAST('' AS varchar(max)) AS check_definition,CAST(0 AS varchar(5)) AS is_disabled,CAST(0 AS varchar(5)) AS is_not_trusted,CAST(t.object_id AS varchar(30))+':'+CAST(kc.unique_index_id AS varchar(20)) AS backing_index_id
FROM sys.key_constraints kc JOIN sys.tables t ON t.object_id=kc.parent_object_id JOIN sys.schemas s ON s.schema_id=t.schema_id JOIN sys.index_columns ic ON ic.object_id=t.object_id AND ic.index_id=kc.unique_index_id AND ic.key_ordinal>0 JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id WHERE t.is_ms_shipped=0)SQL" +
		       condition + R"SQL(
UNION ALL
			SELECT CAST(s.name AS varchar(256)),CAST(t.name AS varchar(256)),CAST(fk.object_id AS varchar(30)),CAST(fk.name AS varchar(256)),CAST('F' AS varchar(5)),CAST(fkc.constraint_column_id AS varchar(20)),CAST(pc.name AS varchar(256)),CAST(rs.name AS varchar(256)),CAST(rt.name AS varchar(256)),CAST(rc.name AS varchar(256)),CAST(fk.update_referential_action_desc AS varchar(64)),CAST(fk.delete_referential_action_desc AS varchar(64)),CAST('' AS varchar(max)),CAST(fk.is_disabled AS varchar(5)),CAST(fk.is_not_trusted AS varchar(5)),CAST('' AS varchar(64))
FROM sys.foreign_keys fk JOIN sys.tables t ON t.object_id=fk.parent_object_id JOIN sys.schemas s ON s.schema_id=t.schema_id JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id=fk.object_id JOIN sys.columns pc ON pc.object_id=fkc.parent_object_id AND pc.column_id=fkc.parent_column_id JOIN sys.tables rt ON rt.object_id=fkc.referenced_object_id JOIN sys.schemas rs ON rs.schema_id=rt.schema_id JOIN sys.columns rc ON rc.object_id=fkc.referenced_object_id AND rc.column_id=fkc.referenced_column_id WHERE t.is_ms_shipped=0)SQL" +
		       condition + R"SQL(
UNION ALL
			SELECT CAST(s.name AS varchar(256)),CAST(t.name AS varchar(256)),CAST(ch.object_id AS varchar(30)),CAST(ch.name AS varchar(256)),CAST('C' AS varchar(5)),CASE WHEN ch.parent_column_id=0 THEN '' ELSE '1' END,CAST(COALESCE(c.name,'') AS varchar(256)),CAST('' AS varchar(256)),CAST('' AS varchar(256)),CAST('' AS varchar(256)),CAST('' AS varchar(64)),CAST('' AS varchar(64)),CAST(ch.definition AS varchar(max)),CAST(ch.is_disabled AS varchar(5)),CAST(ch.is_not_trusted AS varchar(5)),CAST('' AS varchar(64))
FROM sys.check_constraints ch JOIN sys.tables t ON t.object_id=ch.parent_object_id JOIN sys.schemas s ON s.schema_id=t.schema_id LEFT JOIN sys.columns c ON c.object_id=ch.parent_object_id AND c.column_id=ch.parent_column_id WHERE t.is_ms_shipped=0)SQL" +
		       condition + " ORDER BY 1,2,3,6";
	}
	if (category == "indexes") {
		return R"SQL(SELECT CAST(s.name AS varchar(256)) AS schema_name,CAST(t.name AS varchar(256)) AS table_name,CAST(i.object_id AS varchar(30))+':'+CAST(i.index_id AS varchar(20)) AS index_id,CAST(i.name AS varchar(256)) AS index_name,CAST(i.type_desc AS varchar(64)) AS index_type,CAST(i.is_unique AS varchar(5)) AS is_unique,CAST(i.is_primary_key AS varchar(5)) AS is_primary_key,CAST(i.is_disabled AS varchar(5)) AS is_disabled,CAST(i.is_hypothetical AS varchar(5)) AS is_hypothetical,CAST(COALESCE(i.filter_definition,'') AS varchar(max)) AS filter_definition,CAST(ic.key_ordinal AS varchar(20)) AS key_ordinal,CAST(ic.index_column_id AS varchar(20)) AS index_column_id,CAST(ic.is_included_column AS varchar(5)) AS is_included_column,CAST(c.name AS varchar(256)) AS column_name,CAST(ic.is_descending_key AS varchar(5)) AS is_descending_key,CAST(i.fill_factor AS varchar(5)) AS fill_factor,CAST(i.is_padded AS varchar(5)) AS is_padded
FROM sys.indexes i JOIN sys.objects t ON t.object_id=i.object_id JOIN sys.schemas s ON s.schema_id=t.schema_id JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id
WHERE t.is_ms_shipped=0 AND t.type IN ('U','V') AND i.index_id>0)SQL" +
		       condition +
		       " ORDER BY s.name,t.name,i.index_id,CASE WHEN ic.is_included_column=1 THEN 1 ELSE 0 END,CASE WHEN "
		       "ic.key_ordinal=0 THEN ic.index_column_id ELSE ic.key_ordinal END,ic.index_column_id";
	}
	throw InvalidInputException("Unsupported sqlserver_relational_metadata category \"%s\"", category);
}

static unique_ptr<FunctionData> ODBCRelationalMetadataBind(ClientContext &context, TableFunctionBindInput &input,
                                                           vector<LogicalType> &return_types,
                                                           vector<Identifier> &names) {
	lock_guard<std::mutex> relational_metadata_guard(relational_metadata_mutex);
	if (input.inputs.size() > 4) {
		throw BinderException(
		    "sqlserver_relational_metadata expects catalog, category, schema and optional table scope");
	}
	if (input.inputs[0].IsNull() || input.inputs[1].IsNull()) {
		throw BinderException("Parameters to sqlserver_relational_metadata cannot be NULL");
	}
	auto db_name = input.inputs[0].GetValue<string>();
	auto category = input.inputs[1].GetValue<string>();
	string schema;
	if (input.inputs.size() > 2) {
		if (input.inputs[2].IsNull()) {
			throw BinderException("Parameters to sqlserver_relational_metadata cannot be NULL");
		}
		schema = input.inputs[2].GetValue<string>();
	}
	vector<string> tables;
	if (input.inputs.size() == 4) {
		if (input.inputs[3].IsNull() || schema.empty())
			throw BinderException("SQL Server metadata scope requires schema and table names");
		for (const auto &value : ListValue::GetChildren(input.inputs[3])) {
			if (value.IsNull())
				throw BinderException("SQL Server metadata table scope contains NULL");
			auto name = value.GetValue<string>();
			if (name.empty() || name.find('\0') != string::npos ||
			    std::find(tables.begin(), tables.end(), name) != tables.end())
				throw BinderException("SQL Server metadata table scope contains invalid or duplicate names");
			tables.push_back(std::move(name));
		}
		if (tables.empty() || tables.size() > 128)
			throw BinderException("SQL Server metadata table scope must contain 1 to 128 names");
	}
	auto &db_manager = DatabaseManager::Get(context);
	auto db = db_manager.GetDatabase(context, Identifier(db_name));
	if (!db) {
		throw BinderException("Failed to find attached database \"%s\" referenced in sqlserver_relational_metadata",
		                      db_name);
	}
	auto &catalog = db->GetCatalog();
	if (catalog.GetCatalogType() != "sqlserver") {
		throw BinderException("Attached database \"%s\" does not refer to a SQL Server database", db_name);
	}
	auto &odbc_catalog = catalog.Cast<ODBCCatalog>();
	auto &transaction = ODBCTransaction::Get(context, catalog);
	bool legacy = false;
	if (category != "capabilities" && !odbc_catalog.TryGetCachedLegacyVersion(legacy)) {
		auto caps_result = transaction.GetConnection().Query(SQLServerCapabilitiesProbeSQL(),
		                                                     ODBCResultStreaming::FORCE_MATERIALIZATION, &context);
		if (!caps_result->Next()) {
			throw InvalidInputException("SQL Server catalog capability query returned no rows");
		}
		auto supported = caps_result->GetString(0);
		StringUtil::Trim(supported);
		if (supported != "1" && supported != "0") {
			throw InvalidInputException("Unexpected SQL Server catalog capability value \"%s\"", supported);
		}
		legacy = supported != "1";
		odbc_catalog.CacheLegacyVersion(legacy);
	}
	auto sql = SQLServerRelationalMetadataSQL(category, schema, legacy, tables);
	// The ODBC timeout expires before FQE's outer metadata deadline. This is
	// essential: asynchronously interrupting a driver call can leave DuckDB's
	// bind state alive after its native resources have been released.
	auto result =
	    transaction.GetConnection().QueryWithTimeout(sql, ODBCResultStreaming::FORCE_MATERIALIZATION, 20, &context);
	for (auto &field : result->Fields()) {
		names.emplace_back(field.name);
		return_types.push_back(field.duckdb_type);
	}
	if (return_types.empty()) {
		throw InvalidInputException("sqlserver_relational_metadata returned no columns for category \"%s\"", category);
	}
	return make_uniq<ODBCQueryBindData>(catalog, std::move(result), std::move(sql));
}

ODBCRelationalMetadataFunction::ODBCRelationalMetadataFunction()
    : TableFunction("sqlserver_relational_metadata", {LogicalType::VARCHAR, LogicalType::VARCHAR}, ODBCScan,
                    ODBCRelationalMetadataBind, ODBCQueryInitGlobalState, ODBCInitLocalState) {
	serialize = ODBCScanSerialize;
	deserialize = ODBCScanDeserialize;
}

} // namespace duckdb
