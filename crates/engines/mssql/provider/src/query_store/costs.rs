//! Native Query Store cost projections. Compilation totals retain their own lifetime and never borrow a runtime window.
mod statement;
pub(crate) use compilation::Compilation;
use culprit_mssql_knowledge::query_store::compilation;
pub(crate) use statement::{CompilationStatement, bind_statement};
#[cfg(test)]
#[path = "costs/timings/tests.rs"]
mod timing_tests;

fn compilation_columns() -> String {
    format!(
        r#"{identity},
 q.count_compiles,q.avg_compile_duration,
 {timings},
 q.avg_compile_memory_kb,q.last_compile_memory_kb,q.max_compile_memory_kb,
 CONVERT(varchar(40),q.last_compile_start_time,127) AS last_compile,
 DATEDIFF_BIG(second,q.initial_compile_start_time,SYSDATETIMEOFFSET()) AS compiling_s"#,
        identity = super::catalog_sql::query_identity_columns!("q.query_id"),
        timings = compilation::columns()
    )
}

pub(crate) fn compilation_sql() -> String {
    format!(
        r#"DECLARE /* culprit */ @ids xml=CONVERT(xml,@P1);
SELECT /* culprit */ {columns}
FROM sys.query_store_query q
WHERE q.query_id IN(SELECT n.x.value('@id[1]','bigint') FROM @ids.nodes('/ids/id') n(x))
OPTION(MAXDOP 1)"#,
        columns = compilation_columns()
    )
}

/// Bounded export of retained entries, including Culprit's own compilation overhead.
pub(crate) fn compilation_snapshot_sql() -> String {
    format!(
        r#"SELECT /* culprit */ TOP (@P1) {columns}
FROM sys.query_store_query q
OPTION(MAXDOP 1)"#,
        columns = compilation_columns()
    )
}

pub(crate) fn database_compilation_sql() -> String {
    format!(
        r#"SELECT /* culprit */ SUM(CAST(q.count_compiles AS float)) AS compiles,
 SUM(q.avg_compile_duration*q.count_compiles)/1000.0 AS compile_ms,
 CONVERT(varchar(40),MIN(q.initial_compile_start_time),127) AS first_compile,
 CONVERT(varchar(40),MAX(q.last_compile_start_time),127) AS last_compile
FROM sys.query_store_query q
LEFT JOIN sys.query_store_query_text t ON t.query_text_id=q.query_text_id
WHERE q.is_internal_query=0 AND q.is_clouddb_internal_query=0 AND {workload} OPTION(MAXDOP 1)"#,
        workload = crate::statement_origin::application_candidates_sql("t.query_sql_text")
    )
}
