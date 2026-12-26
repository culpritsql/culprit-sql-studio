use crate::query_store::compilation;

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

pub fn compilation_sql() -> String {
    // The list is unpacked on its own. As a part of the statement, SQL Server looked through its newest entries again for
    // every query: 100 of 22,000 queries took 0.7 to 1.4 seconds of CPU, and now take less than 0.1.
    format!(
        r#"DECLARE /* culprit */ @ids xml=CONVERT(xml,@P1);
DECLARE @wanted TABLE(query_id bigint PRIMARY KEY);
INSERT @wanted SELECT DISTINCT n.x.value('@id[1]','bigint') FROM @ids.nodes('/ids/id') n(x);
SELECT /* culprit */ {columns}
FROM sys.query_store_query q
WHERE q.query_id IN(SELECT query_id FROM @wanted)
OPTION(MAXDOP 1)"#,
        columns = compilation_columns()
    )
}

/// How many queries one export keeps.
pub const RECORDED_COMPILATIONS: usize = 256;

/// The first queries that Query Store has, by their number. Culprit's own are among them. The one row more than the
/// export keeps says that there are others.
pub fn compilation_snapshot_sql() -> String {
    // SQL Server keeps the newest entries in memory. With a nested loop it looks through all of them again for every row:
    // with 22,000 queries that took one to three seconds of CPU for 257 rows. The two joins that are named here leave
    // no nested loop. The queries are picked by their number alone first: SQL Server would otherwise sort all of them
    // with every column, and with 15,000 queries that asked for more memory than its queue for small grants gives.
    format!(
        r#"SELECT /* culprit */ TOP ({limit}) {columns}
FROM sys.query_store_query q
WHERE q.query_id IN(SELECT TOP ({limit}) i.query_id FROM sys.query_store_query i ORDER BY i.query_id)
ORDER BY q.query_id
OPTION(MAXDOP 1,MERGE JOIN,HASH JOIN)"#,
        limit = RECORDED_COMPILATIONS + 1,
        columns = compilation_columns()
    )
}

/// How many queries the answer about a compile wait keeps.
pub const HEAVIEST_COMPILATIONS: usize = 20;

/// The queries that needed the most memory to compile, among those that were compiled in the last hour. SQL Server
/// limits compilations by their memory, so these are the ones to look at after a compile wait. The one row more than
/// the answer keeps says that there are others.
pub fn heaviest_compilations_sql() -> String {
    // The number belongs in the text. With a parameter, SQL Server sorts every query of that hour before it returns
    // the first rows: with 22,000 queries that took up to 7.7 MB and spilled to tempdb. With the number in the text it
    // only ever holds that many rows, in 1 MB.
    format!(
        r#"SELECT /* culprit */ TOP ({limit}) {columns}
FROM sys.query_store_query q
WHERE q.last_compile_start_time>=DATEADD(hour,-1,SYSDATETIMEOFFSET())
ORDER BY q.last_compile_memory_kb DESC, q.query_id
OPTION(MAXDOP 1)"#,
        limit = HEAVIEST_COMPILATIONS + 1,
        columns = compilation_columns()
    )
}

pub fn database_compilation_sql() -> String {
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

#[cfg(test)]
mod timing_tests;
