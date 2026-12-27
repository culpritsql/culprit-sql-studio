//! Workload statement queries, families, windowing, and SQL plannability owned by PostgreSQL Knowledge.
use super::{
    PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED, StatementsBase, parallel_workers, scan_identity, temporary_work,
};
use crate::family::{iso_seconds, statements as family};
use crate::row_helpers::{number, opt_text, string};
use crate::scan::PostgresStatement;
use culprit_check_kit::workload_family::FAMILIES_READ;
use culprit_model::{
    Result,
    i18n::{Message, MessageValue},
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit},
    t,
    waits::{WaitClass, WaitStat},
    workload::QueryFamily,
};
use culprit_protocol::{CollectionStop, NativeRow, StatementCounter, StatementQueryMetrics};

pub const TRACK_SETTING_SQL: &str = "SELECT pg_catalog.current_setting('pg_stat_statements.track', true) AS track";

pub fn totals_sql(base: &StatementsBase) -> String {
    format!(
        "SELECT coalesce(sum(total_ms), 0) AS total_ms, coalesce(sum(calls), 0) AS calls, count(*) AS n, coalesce(sum(io_ms), 0) AS io_ms FROM ({base}) s"
    )
}

pub fn decode_totals(row: Option<&impl NativeRow>) -> (f64, f64, f64, f64) {
    row.map(|r| {
        (
            number(r, "total_ms").unwrap_or(0.0),
            number(r, "calls").unwrap_or(0.0),
            number(r, "n").unwrap_or(0.0),
            number(r, "io_ms").unwrap_or(0.0),
        )
    })
    .unwrap_or_default()
}

/// Validate a server-returned `stats_reset` timestamp before binding it as `$1::timestamptz`.
pub fn validated_reset(reset: &str) -> Result<String> {
    culprit_model::time::canonical_time(reset).map_err(|_| CollectionStop::InvalidPage.error())
}

/// Bound window SQL when `pg_stat_statements_info.stats_reset` is known (`$1::text[]` element 1).
pub fn window_sql_with_reset() -> String {
    let start = "(($1::text[])[1])::timestamptz";
    format!(
        "SELECT ({start_text})::text AS start, ({now})::text AS end_at, (extract(epoch FROM now() - ({start})) / 3600)::float8 AS hours",
        start_text = iso_seconds(start),
        now = iso_seconds("now()"),
    )
}

/// Window SQL when no explicit reset timestamp is available (falls back to postmaster start when `save = off`).
pub fn window_sql_without_reset() -> String {
    let start =
        "CASE WHEN current_setting('pg_stat_statements.save', true) = 'off' THEN pg_postmaster_start_time() END";
    format!(
        "SELECT {start_text} AS start, {now} AS end_at, extract(epoch FROM now() - ({start})) / 3600 AS hours",
        start_text = iso_seconds(start),
        now = iso_seconds("now()"),
    )
}

pub fn decode_window(row: Option<&impl NativeRow>) -> (Option<String>, Option<String>, Option<f64>) {
    row.map(|r| {
        let start = opt_text(r, "start");
        let hours = start.as_ref().and_then(|_| number(r, "hours")).filter(|hours| *hours >= 0.0);
        (start, opt_text(r, "end_at"), hours)
    })
    .unwrap_or((None, None, None))
}

pub fn families_sql(base: &StatementsBase) -> String {
    format!(
        r#"WITH s AS ({base}),
         t AS (
           SELECT id, calls, total_ms, query, regexp_replace(regexp_replace(query, '\$\d+', '$N', 'g'), '\s+', ' ', 'g') AS shape
           FROM s WHERE id IS NOT NULL AND query <> '<insufficient privilege>'),
         n AS (
           SELECT id, calls, total_ms, query, shape,
             regexp_replace(regexp_replace(shape, '\$N(\s*,\s*\$N)+', '$N', 'g'), '(\(\$N\)\s*,\s*)+\(\$N\)', '($N), …', 'g') AS family
           FROM t)
         SELECT md5(family) AS key, count(DISTINCT shape) AS variants, sum(calls) AS executions, sum(total_ms) AS total_ms,
                (array_agg(query ORDER BY total_ms DESC))[1] AS sample,
                array_to_string((array_agg(id::text ORDER BY total_ms DESC))[1:5], ',') AS ids
         FROM n GROUP BY family HAVING count(DISTINCT shape) >= 5
         ORDER BY count(DISTINCT shape) DESC LIMIT {FAMILIES_READ}"#
    )
}

pub fn family_of(r: &impl NativeRow) -> QueryFamily {
    QueryFamily {
        key: string(r, "key"),
        sample: string(r, "sample"),
        variants: number(r, "variants").unwrap_or(0.0),
        executions: number(r, "executions").unwrap_or(0.0),
        total_time_ms: number(r, "total_ms").unwrap_or(0.0),
        cached_bytes: None,
        query_ids: string(r, "ids").split(',').filter(|s| !s.is_empty()).map(str::to_string).collect(),
    }
}

/// Native columns retain their source units; the common projection owns exact-count and QueryStat policy.
pub fn query_stat(row: &impl NativeRow) -> Result<PostgresStatement> {
    let mut counters = Vec::new();
    for (column, key, unit) in [
        ("calls", RuntimeMetricKey::Executions, RuntimeMetricUnit::Count),
        ("total_ms", RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds),
        ("rows", RuntimeMetricKey::Rows, RuntimeMetricUnit::Count),
        ("reads", RuntimeMetricKey::LogicalReads, RuntimeMetricUnit::Count),
        ("phys", RuntimeMetricKey::PhysicalReads, RuntimeMetricUnit::Count),
    ] {
        let total = if unit == RuntimeMetricUnit::Count {
            family::integer(row, column)?.map(MeasurementValue::Integer)
        } else {
            number(row, column).map(MeasurementValue::Real)
        };
        if let Some(total) = total {
            counters.push(StatementCounter { key, unit, total });
        }
    }
    for (name, key) in
        [("parallel_workers_to_launch", PG_WORKERS_REQUESTED), ("parallel_workers_launched", PG_WORKERS_LAUNCHED)]
    {
        if let Some(total) = family::integer(row, name)? {
            counters.push(StatementCounter {
                key: RuntimeMetricKey::Native(key.into()),
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::Integer(total),
            });
        }
    }
    let distribution = RuntimeMetric {
        key: RuntimeMetricKey::Duration,
        unit: RuntimeMetricUnit::Milliseconds,
        average: number(row, "mean_ms"),
        minimum: number(row, "min_ms").map(MeasurementValue::Real),
        maximum: number(row, "max_ms").map(MeasurementValue::Real),
        last: None,
        standard_deviation: number(row, "stddev_ms"),
    };
    // This scan query computes one native aggregate. It does not claim a reset-qualified retained entry.
    let metrics = StatementQueryMetrics::from_counters(&counters, Some(&distribution))?
        .ok_or_else(|| CollectionStop::InvalidPage.error())?;
    let costs = parallel_workers(&counters).map(Into::into);
    let mut query = metrics.into_query(string(row, "id"), string(row, "query"), costs);
    query.temporary_work = temporary_work(row)?;
    query.native_identity = Some(scan_identity(row)?);
    // stats_since is the counter lifetime, not the first execution of this SQL.
    // Disk time is the only part of a statement's time PostgreSQL measures per statement.
    if let Some(ms) = number(row, "io_ms").filter(|ms| *ms > 0.0) {
        query.waits.push(WaitStat {
            mechanism: None,
            category: Some(WaitClass::Io),
            wait_type: Some(t!("provider.postgres.wait.data_files")),
            wait_ms: Some(ms),
            tasks: None,
        });
    }
    Ok(query)
}

/// Planning is quick unless another session locks one of the tables. After this many statements that ran out of time a
/// scan plans no more, so that its other reads still have some.
pub const MAX_SLOW_PLANS: u32 = 3;

/// What happened to the heavy statements that a scan wanted a plan of.
#[derive(Default)]
pub struct PlanCounts {
    /// Those it tried to plan, without the `slow` ones.
    pub attempted: u32,
    pub planned: u32,
    /// Other roles' statements, which it left.
    pub others: u32,
    /// Planning ran out of time.
    pub slow: u32,
    /// They have a plan, but the sizes of its tables couldn't be read.
    pub without_table_sizes: u32,
}

impl PlanCounts {
    pub fn message(&self) -> Option<Message> {
        let digits = |count: u32| MessageValue::Digits(count.to_string());
        let mut notes = Vec::new();
        if self.planned < self.attempted {
            notes.push(culprit_model::message!(
                "provider.postgres.plans.some_failed",
                planned = digits(self.planned),
                n = self.attempted,
                attempted = digits(self.attempted)
            ));
        }
        if self.slow > 0 {
            notes.push(culprit_model::message!(
                "provider.postgres.plans.out_of_time",
                n = self.slow,
                count = digits(self.slow),
                most = digits(MAX_SLOW_PLANS)
            ));
        }
        if self.without_table_sizes > 0 {
            notes.push(culprit_model::message!(
                "provider.postgres.plans.without_table_sizes",
                n = self.without_table_sizes,
                count = digits(self.without_table_sizes)
            ));
        }
        if self.others > 0 {
            notes.push(culprit_model::message!(
                "provider.postgres.plans.others_unplanned",
                n = self.others,
                count = digits(self.others)
            ));
        }
        (!notes.is_empty()).then(|| Message::paragraph(notes))
    }
}

const TYPED_LITERAL_TYPES: &[&str] =
    &["interval", "timestamptz", "timestamp", "date", "time", "uuid", "jsonb", "json", "inet", "cidr", "numeric"];

/// pg_stat_statements turns `interval '7 days'` into `interval $1`, which is not valid SQL. Rewrite those as `$1::interval`.
pub fn cast_typed_placeholders(statement: &str) -> Option<String> {
    let lower = statement.to_ascii_lowercase();
    let bytes = statement.as_bytes();
    let mut out = String::with_capacity(statement.len() + 16);
    let mut i = 0;
    let mut changed = false;
    'scan: while i < bytes.len() {
        let at_word_start = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if at_word_start {
            for kind in TYPED_LITERAL_TYPES {
                if !lower[i..].starts_with(kind) {
                    continue;
                }
                let after = &statement[i + kind.len()..];
                let trimmed = after.trim_start();
                let gap = after.len() - trimmed.len();
                let digits: String = trimmed
                    .strip_prefix('$')
                    .map(|r| r.chars().take_while(char::is_ascii_digit).collect())
                    .unwrap_or_default();
                if gap == 0 || digits.is_empty() {
                    continue;
                }
                out.push_str(&format!("${digits}::{kind}"));
                i += kind.len() + gap + 1 + digits.len();
                changed = true;
                continue 'scan;
            }
        }
        let ch = statement[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    changed.then_some(out)
}

/// The statement text if it is a single SELECT / INSERT / UPDATE / DELETE / MERGE / WITH that EXPLAIN can plan.
pub fn plannable(text: &str) -> Option<&str> {
    let statement = text.trim().trim_end_matches(';').trim_end();
    if statement.contains(';') {
        return None;
    }
    let keyword = leading_keyword(statement)?;
    matches!(keyword.as_str(), "select" | "insert" | "update" | "delete" | "with" | "merge" | "values" | "table")
        .then_some(statement)
}

pub use culprit_model::sql::leading_keyword;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::CULPRIT_TAG;
    use crate::statements::{statements_base, statements_base_legacy};

    #[test]
    fn plannable_statements() {
        assert_eq!(plannable("SELECT * FROM t WHERE id = $1;"), Some("SELECT * FROM t WHERE id = $1"));
        assert_eq!(plannable("/* app */ update t set a = $1"), Some("/* app */ update t set a = $1"));
        assert_eq!(
            plannable("-- hi\nWITH x AS (SELECT 1) SELECT * FROM x"),
            Some("-- hi\nWITH x AS (SELECT 1) SELECT * FROM x")
        );
        assert_eq!(plannable("BEGIN"), None);
        assert_eq!(plannable("SET work_mem = $1"), None);
        assert_eq!(plannable("SELECT 1; DROP TABLE t"), None);
        assert_eq!(plannable("(SELECT 1) UNION (SELECT 2)"), Some("(SELECT 1) UNION (SELECT 2)"));
    }

    #[test]
    fn typed_placeholders_become_casts() {
        assert_eq!(
            cast_typed_placeholders("SELECT 1 FROM t WHERE c > now() - interval $1 AND d = DATE $2").as_deref(),
            Some("SELECT 1 FROM t WHERE c > now() - $1::interval AND d = $2::date")
        );
        assert_eq!(cast_typed_placeholders("SELECT update_date FROM t WHERE id = $1"), None);
    }

    #[test]
    fn one_row_per_native_entry_keeps_roles_and_lifetimes_separate() {
        let profile = &culprit_postgres_portable::PROFILE;
        let public_pgss = crate::probe::statements_relation("public", profile).unwrap();
        let schema_pgss = crate::probe::statements_relation("s", profile).unwrap();
        let base = statements_base(&public_pgss, 160_000, false);
        assert!(base.contains("GROUP BY queryid, userid, dbid, toplevel"), "{base}");
        assert!(base.contains("sum(calls) AS calls") && base.contains("sum(total_exec_time) AS total_ms"));
        assert!(base.contains("max(max_exec_time) AS max_ms") && base.contains("min(min_exec_time) AS min_ms"));
        assert!(base.contains("sum(calls * (stddev_exec_time ^ 2 + mean_exec_time ^ 2))"));
        assert!(base.contains(" AND toplevel") && base.contains(&format!("NOT LIKE '%{CULPRIT_TAG}'")));
        assert!(
            base.contains(
                "FILTER (WHERE pg_get_userbyid(userid) = session_user AND current_user = session_user))[1] AS own_query"
            ),
            "{base}"
        );
        assert!(!base.contains("regrole"), "{base}");
        let old = statements_base(&public_pgss, 120_000, false);
        assert!(
            old.contains("sum(total_time)") && !old.contains("toplevel") && old.contains("NULL::text AS stats_since")
        );
        let recent = statements_base(&schema_pgss, 170_000, false);
        assert!(recent.contains("GROUP BY queryid, userid, dbid, toplevel, stats_since"));
        assert!(recent.contains("bool_and(minmax_stats_since = stats_since)"));
        assert!(!recent.contains("AS first_seen"));
        assert!(statements_base_legacy(&schema_pgss).contains("GROUP BY queryid"));
    }

    #[test]
    fn reset_must_be_a_timestamp_before_parameter_binding() {
        assert!(validated_reset("2026-01-01T10:00:00Z").is_ok());
        assert!(validated_reset("2026-01-01'; DROP TABLE x; --").is_err());
    }

    #[test]
    fn a_family_counts_texts_not_statement_ids() {
        let relation = crate::probe::statements_relation("public", &culprit_postgres_portable::PROFILE).unwrap();
        let sql = families_sql(&statements_base(&relation, 160_000, false));
        assert!(sql.contains("count(DISTINCT shape) AS variants"), "{sql}");
        assert!(sql.contains("HAVING count(DISTINCT shape) >= 5"));
        assert!(sql.ends_with("LIMIT 16"), "one more than a report lists: {sql}");
    }

    #[test]
    fn plan_notes_in_english() {
        let failed = "Planned 3 of 5 heavy statements. The rest could not be planned: their recorded text is truncated, \
                      is not valid SQL once constants are replaced by placeholders, or uses objects this login cannot see.";
        let others = "2 heavy statements other roles ran were left unplanned: this login can do more than read \
                      statistics, and planning a statement runs the functions it reaches with this login's privileges. \
                      A login with only pg_monitor, and SELECT on the tables, plans them.";
        let slow = "2 heavy statements have no plan because planning them ran out of time, for example because another \
                    session locks one of their tables. After 3 of those, a scan plans no more.";
        let sizes = "2 plans don't say how many rows their tables have, because that read failed.";
        let note = |counts: PlanCounts| counts.message().map(|note| note.render());
        let all = || PlanCounts { attempted: 5, planned: 5, ..PlanCounts::default() };
        assert_eq!(note(PlanCounts::default()), None);
        assert_eq!(note(all()), None);
        assert_eq!(note(PlanCounts { planned: 3, ..all() }).as_deref(), Some(failed));
        assert_eq!(note(PlanCounts { others: 2, ..all() }).as_deref(), Some(others));
        assert_eq!(note(PlanCounts { slow: 2, ..all() }).as_deref(), Some(slow));
        assert_eq!(note(PlanCounts { without_table_sizes: 2, ..all() }).as_deref(), Some(sizes));
        assert_eq!(note(PlanCounts { planned: 3, others: 2, ..all() }), Some(format!("{failed} {others}")));
    }
}
