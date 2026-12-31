//! Counter and definition rows use the same source identity and independent SQL projections.

pub use crate::read_sql::statements::{
    CapturedStatement, NativeStatementText, StatementDefinition, StatementIdentity, definition, identity, integer,
    nonnegative,
};

use crate::QuotedRelation;
use culprit_check_kit::statement_changes::CounterEpoch;
use culprit_model::{Profile, ResetMarker, Result, time::canonical_time};
use culprit_protocol::NativeRow;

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

/// When the server last set the counters of all statements to zero, and how often it has removed the ones that ran least
/// to make room.
const ALL_RESET: &str = "all_reset";
const REMOVALS: &str = "removals";

/// Asks for both. The server answers them once for the whole read, after it has gone through the entries. An entry that it
/// removed before then is in the number. Only version 1.9 of the extension and later ones have the view.
pub fn epoch_columns(profile: &Profile, extension_schema: &str) -> Result<[String; 2]> {
    let info = QuotedRelation::qualified(profile, extension_schema, "pg_stat_statements_info")?;
    let reset = crate::read_sql::iso_micros("i.stats_reset");
    Ok([
        format!("(SELECT {reset} FROM {info} i) AS {ALL_RESET}"),
        format!("(SELECT i.dealloc::text FROM {info} i) AS {REMOVALS}"),
    ])
}

/// What a row of such a read says about the counters of all statements. A crash sets both numbers anew, although the
/// server keeps its own start. `pg_stat_statements_reset` for one statement, user or database changes neither of them.
pub fn counter_epoch(row: &impl NativeRow) -> Result<CounterEpoch> {
    Ok(CounterEpoch { reset: reset_marker(row, ALL_RESET)?, removals: integer(row, REMOVALS)? })
}

/// Since when a counter counts. A server that doesn't say leaves it open.
pub fn reset_marker(row: &impl NativeRow, column: &str) -> Result<ResetMarker> {
    let since = row.value(column).flatten().map(|since| canonical_time(since).map(ResetMarker::At));
    Ok(since.transpose()?.unwrap_or(ResetMarker::Unknown))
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
    qualified_function: &QuotedRelation,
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
    use culprit_model::Counter;
    use culprit_protocol::text_query::Row;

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

    #[test]
    fn a_server_says_since_when_it_counts_and_how_much_it_has_removed() {
        let columns = epoch_columns(&culprit_yugabyte_portable::PROFILE, "stats views").unwrap();
        let info = "FROM \"stats views\".\"pg_stat_statements_info\" i) AS";
        let [reset, removals] = &columns;
        assert!(reset.contains("i.stats_reset") && reset.ends_with(&format!("{info} all_reset")), "{reset}");
        assert_eq!(removals, &format!("(SELECT i.dealloc::text {info} removals"));

        let row = |reset: Option<&str>, removals: Option<&str>| {
            let fields = [("all_reset", reset), ("removals", removals)];
            Row::from_fields(fields.map(|(name, value)| (name.into(), value.map(str::to_owned))))
        };
        let said = counter_epoch(&row(Some("2026-10-01T02:00:00+02:00"), Some("3"))).unwrap();
        let start = ResetMarker::At(canonical_time("2026-10-01T00:00:00Z").unwrap());
        assert_eq!(said, CounterEpoch { reset: start, removals: Some(Counter::new(3)) });
        assert_eq!(counter_epoch(&row(None, None)).unwrap(), CounterEpoch::UNKNOWN);
        assert!(counter_epoch(&row(Some("yesterday"), None)).is_err());
        assert!(counter_epoch(&row(None, Some("-1"))).is_err());
    }
}
