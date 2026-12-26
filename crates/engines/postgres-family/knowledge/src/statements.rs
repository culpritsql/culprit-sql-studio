//! Counter and definition rows use the same source identity and independent SQL projections.

pub use crate::read_sql::statements::{
    CapturedStatement, NativeStatementText, StatementDefinition, StatementIdentity, definition, identity, integer,
    nonnegative,
};

/// Standard native identity fields for any selected statement point.
pub fn entry_columns(capture_clock: bool, top_level: bool) -> Vec<String> {
    let mut columns =
        vec!["s.userid::text AS userid".into(), "s.dbid::text AS dbid".into(), "s.queryid::text AS queryid".into()];
    if capture_clock {
        columns.push(clock_column("pg_catalog.clock_timestamp()", "observed_at"));
    }
    if top_level {
        columns.push("s.toplevel::text AS toplevel".into());
    }
    columns
}

pub fn clock_column(expression: &str, alias: &str) -> String {
    format!("{} AS {alias}", crate::read_sql::iso_micros(expression))
}

#[derive(Clone, Copy)]
pub enum DefinitionColumn {
    Query,
    Sql,
}

impl DefinitionColumn {
    pub fn alias(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Sql => "sql",
        }
    }

    pub fn columns(self, max_sql_bytes: usize) -> [String; 2] {
        let alias = self.alias();
        [
            format!(
                "CASE WHEN pg_catalog.octet_length(s.query)<={max_sql_bytes} THEN s.query ELSE NULL END AS {alias}"
            ),
            "pg_catalog.octet_length(s.query)::text AS source_text_bytes".into(),
        ]
    }
}

/// The owner has already admitted the native function, database and reader generation.
/// Counter projections never ask the extension to return statement text. `listed` is the condition of a selection.
/// `definitions` asks for the text and names the counter by which the most expensive statements come first.
pub fn point_sql(
    qualified_function: &crate::QuotedRelation,
    database_oid: u32,
    user_oid: Option<u32>,
    definitions: Option<&str>,
    columns: &[String],
    listed: Option<&str>,
    limit: usize,
) -> String {
    let restricted_user = user_oid.map(|id| format!(" AND s.userid={id}")).unwrap_or_default();
    let listed = listed.map(|condition| format!(" AND {condition}")).unwrap_or_default();
    let order = definitions.map(|total| format!(" ORDER BY s.{total} DESC,s.userid,s.queryid")).unwrap_or_default();
    format!(
        "SELECT {} FROM {qualified_function}({}) s WHERE s.dbid={database_oid}{restricted_user}{listed}{order} LIMIT {limit}",
        columns.join(","),
        definitions.is_some()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_statement_queries_separate_text_from_native_counter_points() {
        let function =
            crate::QuotedRelation::qualified(&culprit_yugabyte_portable::PROFILE, "catalog", "pg_stat_statements")
                .unwrap();
        type PointQuery =
            fn(&crate::QuotedRelation, u32, Option<u32>, Option<&str>, &[String], Option<&str>, usize) -> String;
        let point: PointQuery = point_sql;
        let mut counters = entry_columns(true, true);
        counters.push("s.calls::text AS calls".into());
        let counters = point(&function, 23, None, None, &counters, Some("(s.calls>4)"), 21);
        assert!(counters.contains("AS observed_at"));
        assert!(counters.contains("s.toplevel::text AS toplevel"));
        assert!(!counters.contains("s.query ") && !counters.contains("octet_length"));
        assert!(
            counters.ends_with("\"catalog\".\"pg_stat_statements\"(false) s WHERE s.dbid=23 AND (s.calls>4) LIMIT 21")
        );

        let mut definitions = entry_columns(false, false);
        definitions.extend(DefinitionColumn::Sql.columns(40));
        let definitions = point(&function, 23, Some(7), Some("total_time"), &definitions, None, 21);
        assert!(definitions.contains("octet_length(s.query)<=40 THEN s.query ELSE NULL END AS sql"));
        assert!(
            definitions.ends_with("\"catalog\".\"pg_stat_statements\"(true) s WHERE s.dbid=23 AND s.userid=7 ORDER BY s.total_time DESC,s.userid,s.queryid LIMIT 21"),
            "a list that is too long keeps the statements that cost the most"
        );
    }
}
