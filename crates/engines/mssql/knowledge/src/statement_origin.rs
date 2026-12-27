//! One owner for SQL tagging, template identity and provenance decoding, shared by every native source.
use crate::row::{NativeRow, integer};
use culprit_model::workload::StatementOrigin;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub const PROVENANCE_PREFIX_CHARACTERS: usize = 2048;
/// Native boxed editions have no cloud-internal query population. Other products remain unknown.
/// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-query-store-query-transact-sql
/// https://learn.microsoft.com/sql/t-sql/functions/serverproperty-transact-sql
pub const BOXED_CACHE_CLOUD_INTERNAL: &str =
    "CASE WHEN CONVERT(int,SERVERPROPERTY('EngineEdition')) IN(2,3,4) THEN 0 ELSE CAST(NULL AS int) END";
pub const OWN_QUERY_MARKER: &str = "/* culprit */";
pub const MONITORING_QUERY_MARKER: &str = "/* culprit:monitor */";

/// Marks each recorded DML statement. Other monitoring commands carry the same provenance on the batch.
pub fn monitoring_batch(sql: &str) -> String {
    let template = template_id(sql);
    tag_native_batch(sql, &format!("{OWN_QUERY_MARKER} {MONITORING_QUERY_MARKER} /* culprit:template:{template} */"))
}
/// The beginning of a statement that runs from a string. Query Store drops a comment in front of a statement, so the marks
/// stand behind its first word. The server puts the rest together, so there is no hash of the whole statement.
pub fn nested_beginning(sql: &str) -> String {
    culprit_mssql_portable::mark_mssql_statements(sql, &format!("{OWN_QUERY_MARKER} {MONITORING_QUERY_MARKER}"))
}
fn tag_native_batch(sql: &str, marker: &str) -> String {
    let marked = culprit_mssql_portable::mark_mssql_statements(sql, marker);
    // Control and metadata commands such as SET, KILL and DBCC need a batch marker even when Query Store does
    // not retain them as DML statements. User-requested actions keep generic provenance, without a template ID.
    if marked == sql { format!("{marker}\n{sql}") } else { marked }
}
pub fn template_id(sql: &str) -> String {
    culprit_model::plan::digest(sql.as_bytes())
}

/// A requested command has generic Culprit ownership, without a monitoring template identity.
pub fn requested_batch(sql: &str) -> String {
    tag_native_batch(sql, OWN_QUERY_MARKER)
}

/// A native pushdown may exclude a proven marker, but never calls retained/ambiguous text application-owned.
/// Only a first marker before any quote, quoted name or comment opener proves an actual outer block comment.
/// The bounded prefix makes this a conservative candidate filter; full provenance remains the decoder's job.
pub fn application_candidates_sql(column: &str) -> String {
    let text = format!("LEFT(({column}) COLLATE Latin1_General_100_BIN2,{PROVENANCE_PREFIX_CHARACTERS})");
    let position = format!("CHARINDEX(N'{OWN_QUERY_MARKER}',{text})");
    let before = format!("LEFT({text},CASE WHEN {position}>0 THEN {position}-1 ELSE 0 END)");
    let ambiguous = ["NCHAR(39)", "NCHAR(34)", "N'['", "N'--'", "N'/*'"]
        .into_iter()
        .map(|delimiter| format!("CHARINDEX({delimiter},{before})>0"))
        .collect::<Vec<_>>()
        .join(" OR ");
    // Outside this small ASCII prefix subset, leave eligibility to the full decoder rather than infer ownership.
    let unusual = format!("PATINDEX(N'%[^'+NCHAR(9)+NCHAR(10)+NCHAR(13)+N' -~]%',COALESCE({before},N''))>0");
    format!("({column} IS NULL OR {position}=0 OR {ambiguous} OR {unusual})")
}

pub struct Provenance {
    pub origin: StatementOrigin,
    pub template_id: Option<String>,
}
pub fn read_in(row: &NativeRow, text: Option<&str>, grammar: &culprit_model::dialect::GrammarProfile) -> Provenance {
    let Some(text) = text else { return Provenance { origin: internal(row), template_id: None } };
    let Ok(Some(comments)) = culprit_model::sql::lexer::block_comments_for_grammar(text, grammar) else {
        return Provenance { origin: StatementOrigin::Unknown, template_id: None };
    };
    from_comments(row, &comments)
}
/// A truncated prefix can prove a completed Culprit marker, but cannot prove application ownership.
pub fn read_prefix_in(
    row: &NativeRow,
    text: Option<&str>,
    complete: bool,
    grammar: &culprit_model::dialect::GrammarProfile,
) -> Provenance {
    if complete {
        return read_in(row, text, grammar);
    }
    let Some(text) = text else { return Provenance { origin: internal(row), template_id: None } };
    let Ok(Some(comments)) = culprit_model::sql::lexer::block_comments_in_prefix_for_grammar(text, grammar) else {
        return Provenance { origin: StatementOrigin::Unknown, template_id: None };
    };
    let mut provenance = from_comments(row, &comments);
    if !provenance.origin.is_culprit() && provenance.origin != StatementOrigin::EngineInternal {
        provenance.origin = StatementOrigin::Unknown;
    }
    provenance
}
fn from_comments(row: &NativeRow, comments: &[&str]) -> Provenance {
    let origin = if comments.contains(&MONITORING_QUERY_MARKER) {
        StatementOrigin::CulpritMonitoring
    } else if comments.contains(&OWN_QUERY_MARKER) {
        StatementOrigin::Culprit
    } else {
        match (integer(row, "engine_internal"), integer(row, "cloud_internal")) {
            (Ok(1), _) | (_, Ok(1)) => StatementOrigin::EngineInternal,
            (Ok(0), Ok(0)) => StatementOrigin::Application,
            _ => StatementOrigin::Unknown,
        }
    };
    let template_id = (origin == StatementOrigin::CulpritMonitoring).then(|| template(comments)).flatten();
    Provenance { origin, template_id }
}
fn internal(row: &NativeRow) -> StatementOrigin {
    if matches!(integer(row, "engine_internal"), Ok(1)) || matches!(integer(row, "cloud_internal"), Ok(1)) {
        StatementOrigin::EngineInternal
    } else {
        StatementOrigin::Unknown
    }
}
fn template(comments: &[&str]) -> Option<String> {
    let mut found = None;
    for comment in comments {
        if let Some(id) = comment.strip_prefix("/* culprit:template:").and_then(|value| value.strip_suffix(" */")) {
            if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
                return None;
            }
            if found.is_some_and(|before| before != id) {
                return None;
            }
            found = Some(id);
        }
    }
    found.map(str::to_owned)
}

#[cfg(test)]
mod tests;
