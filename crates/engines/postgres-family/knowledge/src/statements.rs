//! Counter and definition rows use the same source identity and independent SQL projections.

use culprit_model::Counter;

pub use crate::read_sql::statements::{
    CapturedStatement, StatementDefinition, StatementIdentity, definition, identity, integer, nonnegative,
};

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementCounters {
    pub identity: StatementIdentity,
    pub calls: Counter,
    pub total_time_ms: Option<f64>,
    pub rows: Option<Counter>,
    pub shared_blocks_hit: Option<Counter>,
    pub shared_blocks_read: Option<Counter>,
}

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
/// Counter projections never ask the extension to return statement text.
pub fn point_sql(
    qualified_function: &crate::QuotedRelation,
    database_oid: u32,
    user_oid: Option<u32>,
    definitions: bool,
    columns: &[String],
    limit: usize,
) -> String {
    let restricted_user = user_oid.map(|id| format!(" AND s.userid={id}")).unwrap_or_default();
    format!(
        "SELECT {} FROM {qualified_function}({definitions}) s WHERE s.dbid={database_oid}{restricted_user} LIMIT {limit}",
        columns.join(",")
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
        let mut counters = entry_columns(true, true);
        counters.push("s.calls::text AS calls".into());
        let counters = point_sql(&function, 23, None, false, &counters, 21);
        assert!(counters.contains("AS observed_at"));
        assert!(counters.contains("s.toplevel::text AS toplevel"));
        assert!(!counters.contains("s.query ") && !counters.contains("octet_length"));
        assert!(counters.ends_with("\"catalog\".\"pg_stat_statements\"(false) s WHERE s.dbid=23 LIMIT 21"));

        let mut definitions = entry_columns(false, false);
        definitions.extend(DefinitionColumn::Sql.columns(40));
        let definitions = point_sql(&function, 23, Some(7), true, &definitions, 21);
        assert!(definitions.contains("octet_length(s.query)<=40 THEN s.query ELSE NULL END AS sql"));
        assert!(
            definitions.ends_with("\"catalog\".\"pg_stat_statements\"(true) s WHERE s.dbid=23 AND s.userid=7 LIMIT 21")
        );
    }

    #[test]
    fn point_sql_takes_quoted_relation() {
        let prod = include_str!("statements.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .replace("( ", "(");
        assert!(
            prod.contains("pub fn point_sql(qualified_function: &QuotedRelation,")
                || prod.contains("pub fn point_sql(qualified_function: &crate::QuotedRelation,"),
            "point_sql must take &QuotedRelation rather than a raw pre-quoted &str"
        );
    }
}
