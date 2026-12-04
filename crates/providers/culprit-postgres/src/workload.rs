//! Statement counters, families and safe plan capture from pg_stat_statements.
use crate::read::QueryRead;
use crate::{
    probe::{Probe, StatementsAccess},
    read::{query, query_one},
    rows::iso,
};
use culprit_core::i18n::{Message, MessageValue};
use culprit_core::telemetry::{
    CollectionStop, MeasurementValue, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter,
    StatementQueryMetrics,
};
use culprit_core::{PlanKind, QueryFamily, QueryStat, Result, Setting, SnapshotOptions, WaitStat, Workload, t};

pub(crate) struct CollectedWorkload {
    pub(crate) workload: Workload,
    pub(crate) plan_note: Option<Message>,
    /// Why no statement was planned, when the login may not plan here (`crate::trust`).
    pub(crate) plans_withheld: Option<culprit_core::Error>,
    pub(crate) families: Vec<QueryFamily>,
    /// pg_stat_statements' own counters (entries evicted since reset), surfaced as status settings.
    pub(crate) status: Vec<Setting>,
    /// Disk read/write time across all statements (zero unless track_io_timing is on).
    pub(crate) io_ms: f64,
}

/// Native columns retain their source units; the common projection owns exact-count and QueryStat policy.
fn query_stat(row: &crate::rows::Row) -> Result<QueryStat> {
    let mut counters = Vec::new();
    for (column, key, unit) in [
        ("calls", RuntimeMetricKey::Executions, RuntimeMetricUnit::Count),
        ("total_ms", RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds),
        ("rows", RuntimeMetricKey::Rows, RuntimeMetricUnit::Count),
        ("reads", RuntimeMetricKey::LogicalReads, RuntimeMetricUnit::Count),
        ("phys", RuntimeMetricKey::PhysicalReads, RuntimeMetricUnit::Count),
    ] {
        let total = if unit == RuntimeMetricUnit::Count {
            row.text(column).map(MeasurementValue::Integer)
        } else {
            row.number(column).map(MeasurementValue::Real)
        };
        if let Some(total) = total {
            counters.push(StatementCounter { key, unit, total });
        }
    }
    for (name, key) in [
        ("parallel_workers_to_launch", culprit_core::telemetry::PG_WORKERS_REQUESTED),
        ("parallel_workers_launched", culprit_core::telemetry::PG_WORKERS_LAUNCHED),
    ] {
        if let Some(total) = row.text(name) {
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
        average: row.number("mean_ms"),
        minimum: row.number("min_ms").map(MeasurementValue::Real),
        maximum: row.number("max_ms").map(MeasurementValue::Real),
        last: None,
        standard_deviation: row.number("stddev_ms"),
    };
    // This scan query computes one native aggregate. It does not claim a reset-qualified retained entry.
    let metrics = StatementQueryMetrics::from_counters(&counters, Some(&distribution))?
        .ok_or_else(|| CollectionStop::InvalidPage.error())?;
    let mut query = metrics.into_query(row.string("id"), row.string("query"));
    query.temporary_work = crate::native::statements::temporary_work(row)?;
    query.native_identity = Some(crate::native::statements::scan_identity(row)?);
    // stats_since is the counter lifetime, not the first execution of this SQL.
    // Disk time is the only part of a statement's time PostgreSQL measures per statement.
    if let Some(ms) = row.number("io_ms").filter(|ms| *ms > 0.0) {
        query.waits.push(WaitStat {
            mechanism: None,
            category: "IO".into(),
            wait_type: Some(t!("provider.postgres.wait.data_files")),
            wait_ms: Some(ms),
            tasks: None,
        });
    }
    Ok(query)
}

pub(crate) async fn collect_workload(
    client: &mut impl QueryRead,
    probe: &Probe,
    options: &SnapshotOptions,
) -> Result<Option<CollectedWorkload>> {
    let StatementsAccess::Usable { relation, info, parallel_workers } = &probe.statements else {
        return Ok(None);
    };
    let base = statements_base(relation, probe.version_num, *parallel_workers);
    match collect_with_base(client, probe, options, &base, info.as_deref()).await {
        // An extension left on its pre-13 column names after pg_upgrade.
        Err(e) if e.code == culprit_core::ErrorCode::InvalidInput && probe.version_num >= 130_000 => {
            collect_with_base(client, probe, options, &statements_base_legacy(relation), info.as_deref()).await
        }
        other => other,
    }
}

async fn collect_with_base(
    client: &mut impl QueryRead,
    probe: &Probe,
    options: &SnapshotOptions,
    base: &str,
    reset: Option<&str>,
) -> Result<Option<CollectedWorkload>> {
    let totals = query_one(
        client,
        &format!("SELECT coalesce(sum(total_ms), 0) AS total_ms, coalesce(sum(calls), 0) AS calls, count(*) AS n, coalesce(sum(io_ms), 0) AS io_ms FROM ({base}) s"),
    )
    .await?;
    let (total_ms, total_calls, count, io_ms) = totals
        .map(|r| {
            (
                r.number("total_ms").unwrap_or(0.0),
                r.number("calls").unwrap_or(0.0),
                r.number("n").unwrap_or(0.0),
                r.number("io_ms").unwrap_or(0.0),
            )
        })
        .unwrap_or_default();

    let (window_start, window_end, window_hours) = window(client, reset).await?;

    let n = options.top_queries.max(1) as f64;
    let by_time = (n * 0.6).ceil() as u32;
    let by_other = (n * 0.2).ceil() as u32;
    let top_sql = format!(
        "WITH s AS ({base}),
         r AS (SELECT s.*,
                 row_number() OVER (ORDER BY total_ms DESC) AS by_time,
                 row_number() OVER (ORDER BY calls DESC) AS by_calls,
                 row_number() OVER (ORDER BY reads DESC) AS by_reads
               FROM s WHERE id IS NOT NULL AND query <> '<insufficient privilege>')
         SELECT * FROM r WHERE by_time <= {by_time} OR by_calls <= {by_other} OR by_reads <= {by_other}
         ORDER BY total_ms DESC LIMIT {limit}",
        limit = options.top_queries.max(1)
    );
    let rows = query(client, &top_sql).await?;
    let mut queries = rows.iter().map(query_stat).collect::<Result<Vec<_>>>()?;
    // The text of each statement as this login ran it, when it did: the only text an elevated login plans, so what is
    // planned is what passed that check, never another role's copy of the same statement.
    let own: std::collections::HashMap<String, String> =
        rows.iter().filter_map(|r| Some((r.string("id"), r.text("own_query")?))).collect();
    let (plan_note, plans_withheld) = if probe.generic_plans() {
        match attach_plans(client, &mut queries, &own, probe, options.plans).await {
            Ok(note) => (note, None),
            Err(withheld) => (None, Some(withheld)),
        }
    } else {
        (None, None)
    };
    // Families and eviction counts are extras: a failure leaves them out, never the workload.
    let families = query_families(client, base).await.unwrap_or_default();
    let mut status = Vec::new();
    if reset.is_some()
        && let Some(info) = base_relation(base).map(|r| format!("{r}_info"))
        && let Ok(Some(row)) = query_one(client, &format!("SELECT dealloc FROM {info}")).await
        && let Some(dealloc) = row.number("dealloc")
    {
        status.push(Setting {
            name: "pg_stat_statements.dealloc".into(),
            value: format!("{dealloc:.0}"),
            default_value: None,
            scope: "status".into(),
        });
    }

    Ok(Some(CollectedWorkload {
        workload: Workload {
            population: None,
            population_catalog: None,
            source_label: None,
            counter_set: None,
            history_inputs: Vec::new(),
            source: "pg_stat_statements".into(),
            kind: Some(culprit_core::WorkloadKind::StatementStats),
            windowed: false,
            window_start,
            window_end,
            window_hours,
            total_time_ms: total_ms,
            total_cpu_ms: None,
            total_executions: total_calls,
            query_count: count,
            queries,
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            log: None,
        },
        plan_note,
        plans_withheld,
        families,
        status,
        io_ms,
    }))
}

/// When pg_stat_statements started counting. 14+ says (`pg_stat_statements_info.stats_reset`). Before that only a
/// server that discards its statistics at shutdown (`pg_stat_statements.save = off`) bounds it: they started at the
/// last start or later. With `save` on (the default) they outlive restarts, so the start time says nothing: the window
/// is unknown (`window_start` empty, 0 hours) and Culprit's earlier scans of the database narrow it down.
async fn window(
    client: &mut impl QueryRead,
    reset: Option<&str>,
) -> Result<(Option<String>, Option<String>, Option<f64>)> {
    let start = match reset {
        Some(reset) => format!("'{reset}'::timestamptz"),
        None => {
            "CASE WHEN current_setting('pg_stat_statements.save', true) = 'off' THEN pg_postmaster_start_time() END"
                .to_string()
        }
    };
    let window_sql = format!(
        "SELECT {start_text} AS start, {now} AS end_at, extract(epoch FROM now() - ({start})) / 3600 AS hours",
        start_text = iso(&start),
        now = iso("now()")
    );
    let window = query_one(client, &window_sql).await?;
    Ok(window
        .map(|r| {
            let start = r.text("start");
            let hours = start.as_ref().and_then(|_| r.number("hours")).filter(|hours| *hours >= 0.0);
            (start, r.text("end_at"), hours)
        })
        .unwrap_or((None, None, None)))
}

/// The pg_stat_statements relation a base query reads (`"public".pg_stat_statements`).
fn base_relation(base: &str) -> Option<&str> {
    let from = base.find(" FROM ")? + " FROM ".len();
    base[from..].split_whitespace().next()
}

/// Statements pg_stat_statements keeps apart only because a value list has a different length (`IN ($1, $2)` vs
/// `IN ($1, $2, $3)`) or a VALUES clause a different number of rows: each is planned and tracked on its own. A family
/// counts the texts that differ before their lists are collapsed: the same text under several statement ids (one per
/// schema a tenant's search_path resolves to) is one variant, not a value-list split.
async fn query_families(client: &mut impl QueryRead, base: &str) -> Result<Vec<QueryFamily>> {
    Ok(query(client, &families_sql(base)).await?.iter().map(family_of).collect())
}

fn families_sql(base: &str) -> String {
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
         ORDER BY count(DISTINCT shape) DESC LIMIT 15"#
    )
}

fn family_of(r: &crate::rows::Row) -> QueryFamily {
    QueryFamily {
        key: r.string("key"),
        sample: r.string("sample"),
        variants: r.number("variants").unwrap_or(0.0),
        executions: r.number("executions").unwrap_or(0.0),
        total_time_ms: r.number("total_ms").unwrap_or(0.0),
        cached_bytes: None,
        query_ids: r.string("ids").split(',').filter(|s| !s.is_empty()).map(str::to_string).collect(),
    }
}

use crate::native::statements::{statements_base, statements_base_legacy};

/// Attach generic plans to the heaviest plannable statements. Returns a note when some could not be planned, or why
/// this login plans none here.
async fn attach_plans(
    client: &mut impl QueryRead,
    queries: &mut [QueryStat],
    own: &std::collections::HashMap<String, String>,
    probe: &Probe,
    budget: u32,
) -> Result<Option<Message>> {
    // Planning runs the code a statement reaches with this login's privileges (`crate::trust`). A login that can do
    // more than read statistics plans only statements it ran itself, and none while another role's code is in reach;
    // each plan checks again, in its own read-only transaction. Statements are planned under Culprit's own
    // search_path, never the role's that ran them: a statement whose names don't resolve here stays unplanned.
    if probe.elevated {
        let owners = crate::trust::foreign_code(client).await?;
        if !owners.is_empty() {
            return Err(crate::trust::withheld(&owners));
        }
        // Before 14 pg_stat_statements can't tell a statement the login ran from one run inside a function on its
        // behalf (no toplevel): with track = all, another role's trigger code is recorded as this login's own.
        if probe.version_num < 140_000 {
            let track =
                query_one(client, "SELECT pg_catalog.current_setting('pg_stat_statements.track', true) AS track")
                    .await?
                    .and_then(|r| r.text("track"))
                    .unwrap_or_default();
            if track.eq_ignore_ascii_case("all") {
                return Err(culprit_core::Error::new(
                    culprit_core::ErrorCode::PermissionDenied,
                    culprit_core::message!("provider.postgres.plans.track_all"),
                )
                .with_hint(culprit_core::message!("provider.postgres.plans.track_all_hint")));
            }
        }
    }
    let mut order: Vec<usize> = (0..queries.len()).collect();
    order.sort_by(|a, b| queries[*b].total_time_ms.total_cmp(&queries[*a].total_time_ms));
    let (mut attempted, mut planned, mut others) = (0u32, 0u32, 0u32);
    for index in order {
        if attempted >= budget {
            break;
        }
        let text = if probe.elevated {
            match own.get(&queries[index].id) {
                Some(text) => text.as_str(),
                None => {
                    others += plannable(&queries[index].text).is_some() as u32;
                    continue;
                }
            }
        } else {
            queries[index].text.as_str()
        };
        let Some(statement) = plannable(text) else { continue };
        attempted += 1;
        let Some(json) = generic_plan_json(client, statement, probe).await else { continue };
        if let Ok(mut plan) = crate::wire::decode_plan(&json, PlanKind::Generic, statement, probe.owner) {
            crate::tables::fill(client, &mut plan).await;
            if plan
                .edit_portable(|plan| {
                    crate::native_plan::mark_generic(plan);
                    crate::native_plan::mark_planned_text(plan, &queries[index].id);
                    Ok(())
                })
                .is_err()
            {
                continue;
            }
            queries[index].plan = Some(plan);
            planned += 1;
        }
    }
    Ok(plan_notes(planned, attempted, others))
}

/// What a scan says about the heavy statements it didn't plan: those it tried and couldn't, and other roles' it left.
fn plan_notes(planned: u32, attempted: u32, others: u32) -> Option<Message> {
    let mut notes = Vec::new();
    if planned < attempted {
        notes.push(culprit_core::message!(
            "provider.postgres.plans.some_failed",
            planned = MessageValue::Digits(planned.to_string()),
            n = attempted,
            attempted = MessageValue::Digits(attempted.to_string())
        ));
    }
    if others > 0 {
        notes.push(culprit_core::message!(
            "provider.postgres.plans.others_unplanned",
            n = others,
            count = MessageValue::Digits(others.to_string())
        ));
    }
    (!notes.is_empty()).then(|| Message::paragraph(notes))
}

async fn generic_plan_json(client: &mut impl QueryRead, statement: &str, probe: &Probe) -> Option<String> {
    // Statement text was written by whoever ran it; it must lex as exactly one statement before it reaches EXPLAIN.
    let statement = culprit_core::sql::single_statement_for_grammar(statement, probe.owner.grammar()).ok()?;
    let (version_num, elevated) = (probe.version_num, probe.elevated);
    match crate::generic::plan_json(client, statement, version_num, elevated, &crate::wire::POLICY.plan).await {
        Ok(json) => Some(json),
        Err(_) => {
            let rewritten = cast_typed_placeholders(statement)?;
            let rewritten = culprit_core::sql::single_statement_for_grammar(&rewritten, probe.owner.grammar()).ok()?;
            crate::generic::plan_json(client, rewritten, version_num, elevated, &crate::wire::POLICY.plan).await.ok()
        }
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

pub fn leading_keyword(text: &str) -> Option<String> {
    let mut rest = text.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("--") {
            rest = after.split_once('\n').map(|(_, r)| r).unwrap_or("").trim_start();
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = after.split_once("*/").map(|(_, r)| r).unwrap_or("").trim_start();
        } else if let Some(after) = rest.strip_prefix('(') {
            rest = after.trim_start();
        } else {
            break;
        }
    }
    let word: String = rest.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    (!word.is_empty()).then(|| word.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::TAG;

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
        let base = statements_base("public.pg_stat_statements", 160_000, false);
        assert!(base.contains("GROUP BY queryid, userid, dbid, toplevel"), "{base}");
        assert!(base.contains("sum(calls) AS calls") && base.contains("sum(total_exec_time) AS total_ms"));
        assert!(base.contains("max(max_exec_time) AS max_ms") && base.contains("min(min_exec_time) AS min_ms"));
        // Pooled spread: each entry's own and how far its mean sits from the statement's.
        assert!(base.contains("sum(calls * (stddev_exec_time ^ 2 + mean_exec_time ^ 2))"));
        assert!(base.contains(" AND toplevel") && base.contains(&format!("NOT LIKE '%{TAG}'")));
        assert_eq!(base_relation(&base), Some("public.pg_stat_statements"));
        // The login's own text of it, compared by role name (never a role name parsed as an identifier, which an Entra
        // login like someone@example.com isn't), and without a subquery whose FROM would hide the relation.
        assert!(
            base.contains(
                "FILTER (WHERE pg_get_userbyid(userid) = session_user AND current_user = session_user))[1] AS own_query"
            ),
            "{base}"
        );
        assert!(!base.contains("regrole"), "{base}");
        let old = statements_base("public.pg_stat_statements", 120_000, false);
        assert!(
            old.contains("sum(total_time)") && !old.contains("toplevel") && old.contains("NULL::text AS stats_since")
        );
        let recent = statements_base("s.pg_stat_statements", 170_000, false);
        assert!(recent.contains("GROUP BY queryid, userid, dbid, toplevel, stats_since"));
        assert!(recent.contains("bool_and(minmax_stats_since = stats_since)"));
        assert!(!recent.contains("AS first_seen"));
        assert!(statements_base_legacy("s.pg_stat_statements").contains("GROUP BY queryid"));
    }

    #[test]
    fn a_family_counts_texts_not_statement_ids() {
        // The same text under one id per tenant schema is one variant; a different IN-list length is another.
        let sql = families_sql("SELECT 1");
        assert!(sql.contains("count(DISTINCT shape) AS variants"), "{sql}");
        assert!(sql.contains("HAVING count(DISTINCT shape) >= 5"));
    }

    // What a scan says about the statements it didn't plan, word for word.
    #[test]
    fn plan_notes_in_english() {
        let failed = "Planned 3 of 5 heavy statements. The rest could not be planned: their recorded text is truncated, \
                      is not valid SQL once constants are replaced by placeholders, or uses objects this login cannot see.";
        let others = "2 heavy statements other roles ran were left unplanned: this login can do more than read \
                      statistics, and planning a statement runs the functions it reaches with this login's privileges. \
                      A login with only pg_monitor, and SELECT on the tables, plans them.";
        assert_eq!(plan_notes(5, 5, 0), None);
        assert_eq!(plan_notes(3, 5, 0).map(|note| note.render()).as_deref(), Some(failed));
        assert_eq!(plan_notes(5, 5, 2).map(|note| note.render()).as_deref(), Some(others));
        assert_eq!(plan_notes(3, 5, 2).map(|note| note.render()), Some(format!("{failed} {others}")));
    }
}

#[cfg(test)]
#[path = "workload/query_metrics_tests.rs"]
mod query_metrics_tests;

#[cfg(test)]
#[path = "workload/entry_identity_tests.rs"]
mod entry_identity_tests;
