//! Forced plan inspection: scans in forced plans that an existing index could seek, active forced plans summary, and
//! forcing failure reason hints.

use super::*;
use culprit_model::plan::{INDEX_KEEPS_AT_MOST, SCAN_ROWS};
use culprit_model::{AdviceSql, SuggestedSql, format};

/// A scan in a query's forced plan of a table an existing index could seek, the way the scan filters it.
pub(super) struct SeekableScan<'a> {
    node: u32,
    schema: String,
    table: String,
    columns: Vec<String>,
    rows: f64,
    index: &'a IndexStat,
    /// The share of the rows read that the scan keeps.
    kept: f64,
    /// Columns the scan returns that the index doesn't hold, so a seek would look each row up in the table; empty when
    /// it covers them, `None` when the plan doesn't say which columns it returns (counted as lookups).
    lookups: Option<Vec<String>>,
}

/// An index that doesn't hold every column the query reads costs a lookup per row it finds: worth it over a scan only
/// for a filter far narrower than an index's usual bar.
const LOOKUPS_KEEP_AT_MOST: f64 = 0.01;

pub(super) fn seekable_scan<'a>(
    input: &ScanInput<'a, '_>,
    position: usize,
    q: &QueryStat,
    plan_id: &str,
) -> Option<SeekableScan<'a>> {
    // The captured plan is the one that took the most time: the forced one, once the forcing has taken hold.
    let dominant = q.workload_plans().iter().max_by(|a, b| a.total_time_ms.total_cmp(&b.total_time_ms))?;
    if dominant.id != plan_id {
        return None;
    }
    input.optimizer.local_plan(position)?.nodes().into_iter().find_map(|node| {
        if node.kind != NodeKind::Scan {
            return None;
        }
        let (schema, table) = culprit_check_kit::index_findings::plan_target_in(
            &input.fields.server.database,
            input.server.engine().spec().plan,
            node,
        )?;
        let rows = input.optimizer.catalog.scan_rows(node, &schema, &table)?;
        if rows < SCAN_ROWS {
            return None;
        }
        // The bar every index claim uses (`PlanNode::kept_share`): a scan that keeps much of what it reads is the right
        // plan, forced or not. Rows read as `scan_rows` counts them: a whole table, unless the index is filtered.
        let kept =
            (node.act_rows.or_else(|| node.stated_rows_total())? / (rows * node.est_executions.max(1.0))).min(1.0);
        if kept > INDEX_KEEPS_AT_MOST {
            return None;
        }
        let cols = culprit_check_kit::predicate_columns::predicate_columns(node.predicate.as_deref()?);
        let mut columns = cols.equality.clone();
        columns.extend(cols.range.into_iter().take(1));
        if columns.is_empty() {
            return None;
        }
        let index = input.optimizer.catalog.leading_index(&schema, &table, &cols.equality, &columns)?;
        // Without the plan's output columns, coverage is unknown: count it as lookups.
        let lookups = node.facts().output_columns.as_ref().map(|list| uncovered(&input.fields.indexes, index, list));
        if lookups.as_ref().is_none_or(|l| !l.is_empty()) && kept > LOOKUPS_KEEP_AT_MOST {
            return None;
        }
        Some(SeekableScan { node: node.id, schema, table, columns, rows, index, kept, lookups })
    })
}

/// Columns of a plan's output list the index doesn't hold: not a key, not included, and not the clustered key every
/// nonclustered index carries.
fn uncovered(indexes: &[IndexStat], index: &IndexStat, output: &[String]) -> Vec<String> {
    if index.is_clustered {
        return Vec::new();
    }
    let clustered = indexes.iter().find(|i| {
        i.is_clustered && i.schema.eq_ignore_ascii_case(&index.schema) && i.table.eq_ignore_ascii_case(&index.table)
    });
    let held: Vec<String> = index
        .key_names()
        .into_iter()
        .map(str::to_string)
        .chain(index.include.iter().cloned())
        .chain(clustered.map(|c| c.key_names().into_iter().map(str::to_string).collect::<Vec<_>>()).unwrap_or_default())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    output
        .iter()
        .filter(|c| {
            !c.is_empty()
                && !culprit_mssql_portable::plan::SYNTHETIC_COLUMN_PREFIXES.iter().any(|prefix| c.starts_with(prefix))
                && !held.contains(&c.to_ascii_lowercase())
        })
        .cloned()
        .collect()
}

/// Who forced a plan, as Query Store and the tuning recommendations say.
#[derive(Clone, Copy)]
pub(super) enum Forcing<'s> {
    /// Automatic tuning (automatic plan correction), on the date it applied its recommendation where known.
    Automatic(Option<&'s str>),
    /// Someone, by hand.
    Hand,
    /// Query Store doesn't say.
    Unknown,
}

impl Forcing<'_> {
    /// The `how` a message selects on, and the date for `automatic_on`.
    fn said(self, taken_at: &str) -> (&'static str, String) {
        match self {
            Forcing::Automatic(Some(at)) => ("automatic_on", format::friendly_date(at, taken_at)),
            Forcing::Automatic(None) => ("automatic", String::new()),
            Forcing::Hand => ("hand", String::new()),
            Forcing::Unknown => ("unknown", String::new()),
        }
    }
}

/// A forced plan that scans where an index could seek, as it stands.
pub struct ForcedScan<'s> {
    pub(super) plan: &'s ForcedPlan,
    query: &'s QueryStat,
    how: Forcing<'s>,
    scan: SeekableScan<'s>,
    /// The query's time in the window: it is one of the window's statements, or its plan couldn't have been read.
    pub(super) impact: QueryImpact,
    /// When the index first showed, where something dates it as new and not to before the forcing.
    newer: Option<&'s str>,
}

impl<'s> ForcedScan<'s> {
    pub(super) fn of(
        plan: &'s ForcedPlan,
        query: &'s QueryStat,
        how: Forcing<'s>,
        forced_at: Option<&str>,
        scan: SeekableScan<'s>,
        impact: QueryImpact,
    ) -> ForcedScan<'s> {
        ForcedScan { plan, query, how, newer: appeared_after(scan.index, forced_at), scan, impact }
    }
}

/// When something dates the index as new (a scan saw it appear, or the database dated a change to its table), and not
/// to before the forcing.
fn appeared_after<'s>(index: &'s IndexStat, forced_at: Option<&str>) -> Option<&'s str> {
    // SQL Server doesn't say which time zone the tuning view's times are in, so within the widest UTC offset (14 hours)
    // of each other their order is unknown.
    const ZONE_UNKNOWN_SECONDS: f64 = 14.0 * 3600.0;
    let before_forcing = |at: &str| match (format::epoch_seconds(at), forced_at.and_then(format::epoch_seconds)) {
        (Some(created), Some(forced)) => created <= forced + ZONE_UNKNOWN_SECONDS,
        _ => false,
    };
    // A restart of the usage counters moves the date too, and says nothing about when the index came.
    index.created_at_latest.as_deref().filter(|at| index.counters_since.as_deref() != Some(at) && !before_forcing(at))
}

pub(super) fn forced_scan_decision(forced: &ForcedScan<'_>) -> Decision<()> {
    let ForcedScan { plan, query, scan, impact, .. } = forced;
    let mut d = tuning_decision(format!("forced-scan:{}", plan.query_id), SubjectKind::Query, &plan.query_id);
    d.facts.cause = Some(FindingCause::ForcedPlanScan);
    d.evidence.impact.score = ScoreBasis::DatabaseTimeShare(impact.share);
    d.evidence.impact.db_time_share = Some(impact.share);
    d.evidence.impact.time_ms_per_day = impact.per_day_ms;
    d.evidence.metrics = vec![
        text_metric(key!("check.tuning_advice.metric.forced_plan"), &plan.plan_id),
        text_metric(key!("check.tuning_advice.metric.index_that_could_seek"), &scan.index.name),
        metric(key!("check.tuning_advice.metric.rows_in_table"), scan.rows, Unit::Rows),
    ];
    d.evidence.queries = vec![QueryRef { id: query.id.clone(), plan_node: Some(scan.node), note: None }];
    d.evidence.last_seen = query.last_seen.as_deref().and_then(|at| culprit_model::UtcInstant::parse(at).ok());
    d
}

pub(super) fn forced_scan_words(
    forced: &ForcedScan<'_>,
    taken_at: &str,
    undo: Option<AdviceSql>,
    redo: Option<AdviceSql>,
) -> Words {
    let ForcedScan { plan: p, query: q, how, scan, newer, .. } = forced;
    let table_name = format!("{}.{}", scan.schema, scan.table);
    let index = &scan.index.name;
    let mut f = Words {
        title: t!(
            "check.tuning_advice.forced_scan.title",
            statement = handle(q).words(),
            table = &scan.table,
            index = index
        ),
        ..Words::default()
    };
    let (how, forced_on) = how.said(taken_at);
    let mut summary = vec![t!(
        "check.tuning_advice.forced_scan.summary",
        plan = number(&p.plan_id),
        how = how,
        date = forced_on,
        query = number(&p.query_id),
        table = &table_name,
        rows = format::count(scan.rows),
        kept = format::percent(scan.kept),
        columns = format::list(&scan.columns),
        index = index,
        n = scan.columns.len()
    )];
    let lookups = match &scan.lookups {
        Some(columns) if columns.is_empty() => None,
        Some(columns) => Some(format::list(columns)),
        None => Some(t!("check.tuning_advice.forced_scan.columns_it_returns")),
    };
    if let Some(columns) = lookups {
        summary.push(t!(
            "check.tuning_advice.forced_scan.lookups",
            index = index,
            columns = columns,
            kept = format::percent(scan.kept)
        ));
    }
    if let Some(at) = newer {
        summary.push(t!(
            "check.tuning_advice.forced_scan.newer",
            index = index,
            date = format::friendly_date(at, taken_at)
        ));
    }
    f.summary = summary.join(" ");
    f.impact_label = culprit_model::format::database_time_share(forced.impact.share);
    f.impact_label_key = key!("support.impact.share").into();
    f.query_notes = vec![Some(t!("check.tuning_advice.forced_scan.note", table = &scan.table))];
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.forced_scan.fix", index = index),
        sql: undo.map(SuggestedSql::advice),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.forced_scan.verify", query = number(&p.query_id), index = index)];
    if let Some(sql) = redo.and_then(super::verification_command) {
        f.verify
            .push(culprit_model::message!("check.tuning_advice.forced_scan.verify_force_again", sql = sql).render());
    }
    f
}

/// Plans listed one by one in the forced-plans finding; the rest are counted.
pub(super) const FORCED_LISTED: usize = 12;

/// A forced plan that applies.
pub(super) struct Forced<'s> {
    pub(super) plan: &'s ForcedPlan,
    pub(super) query: Option<&'s QueryStat>,
    pub(super) how: Forcing<'s>,
    /// Not among the window's statements, and not run for a day or more since this.
    pub(super) quiet: Option<&'s str>,
}

/// The forced plans that apply.
pub struct ForcedPlans<'s> {
    pub(super) kept: Vec<Forced<'s>>,
    /// Automatic plan correction is on, so it keeps checking the plans it forced.
    pub(super) correcting: bool,
}

impl ForcedPlans<'_> {
    fn automatic(&self) -> usize {
        self.kept.iter().filter(|plan| matches!(plan.how, Forcing::Automatic(_))).count()
    }
}

pub(super) fn forced_plans_decision(plans: &ForcedPlans<'_>, database: &str) -> Decision<()> {
    let mut d = tuning_decision("forced-plans", SubjectKind::Database, database);
    let n = plans.kept.len() as f64;
    let automatic = plans.automatic() as f64;
    d.evidence.impact.score = ScoreBasis::Explicit(base_score(Severity::Low) + n.min(10.0) * 0.2);
    d.evidence.metrics.push(metric(key!("check.tuning_advice.metric.forced_plans"), n, Unit::Count));
    if automatic > 0.0 {
        d.evidence.metrics.push(metric(
            key!("check.tuning_advice.metric.forced_by_automatic_tuning"),
            automatic,
            Unit::Count,
        ));
    }
    d.evidence.queries = plans
        .kept
        .iter()
        .filter_map(|p| p.query)
        .take(FORCED_LISTED)
        .map(|q| QueryRef { id: q.id.clone(), plan_node: None, note: None })
        .collect();
    d
}

pub(super) fn forced_plans_words(plans: &ForcedPlans<'_>, taken_at: &str, sql: Option<AdviceSql>) -> Words {
    let kept = &plans.kept;
    let n = kept.len();
    let automatic = plans.automatic();
    let mut f = Words::default();
    let count = format::digits(n.to_string());
    f.title = match (n, automatic) {
        (1, 1) => t!("check.tuning_advice.forced_plans.title.one_automatic"),
        (1, _) => t!("check.tuning_advice.forced_plans.title.one"),
        (_, a) if a == n => t!("check.tuning_advice.forced_plans.title.all_automatic", count = &count),
        (_, 0) => t!("check.tuning_advice.forced_plans.title.none_automatic", count = &count),
        (_, a) => {
            t!(
                "check.tuning_advice.forced_plans.title.some_automatic",
                count = &count,
                automatic = format::digits(a.to_string())
            )
        }
    };
    let mut summary = vec![t!("check.tuning_advice.forced_plans.summary", n = n)];
    match (n, automatic) {
        (_, 0) => {}
        (1, _) => summary.push(t!("check.tuning_advice.forced_plans.automatic.it")),
        (_, a) if a == n => summary.push(t!("check.tuning_advice.forced_plans.automatic.all")),
        (_, 1) => summary.push(t!("check.tuning_advice.forced_plans.automatic.one_of")),
        (_, a) => {
            summary.push(t!("check.tuning_advice.forced_plans.automatic.some", count = format::digits(a.to_string())))
        }
    }
    // Automatic plan correction keeps checking the plans it forced and unforces one that turns out slower, while it is
    // on; a plan forced by hand (or once it's off) stays forced until someone unforces it.
    let checked = if plans.correcting { automatic } else { 0 };
    summary.push(match (n - checked, checked) {
        (0, _) => t!("check.tuning_advice.forced_plans.checked"),
        (_, 0) => t!("check.tuning_advice.forced_plans.unchecked"),
        (1, _) => t!("check.tuning_advice.forced_plans.checked_but_one"),
        (rest, _) => t!("check.tuning_advice.forced_plans.checked_but_some", count = format::digits(rest.to_string())),
    });
    f.summary = summary.join(" ");
    f.impact_label = t!("check.tuning_advice.forced_plans.impact", n = n, count = &count);
    let mut lines: Vec<String> = kept
        .iter()
        .take(FORCED_LISTED)
        .map(|p| {
            let (how, forced_on) = p.how.said(taken_at);
            t!(
                "check.tuning_advice.forced_plans.line",
                query = number(&p.plan.query_id),
                named = if p.query.is_some() { "yes" } else { "no" },
                statement = p.query.map(|query| handle(query).words()).unwrap_or_default(),
                plan = number(&p.plan.plan_id),
                how = how,
                date = forced_on,
                quiet = if p.quiet.is_some() { "yes" } else { "no" },
                since = p.quiet.map(|last| format::friendly_date(last, taken_at)).unwrap_or_default()
            )
        })
        .collect();
    if n > FORCED_LISTED {
        lines
            .push(t!("check.tuning_advice.forced_plans.more", count = format::digits((n - FORCED_LISTED).to_string())));
    }
    f.caveats.push(t!("check.tuning_advice.forced_plans.caveat", plans = lines.join("\n")));
    f.query_notes = kept
        .iter()
        .filter(|p| p.query.is_some())
        .take(FORCED_LISTED)
        .map(|p| Some(t!("check.tuning_advice.forced_plans.note", plan = number(&p.plan.plan_id))))
        .collect();
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.forced_plans.fix"),
        sql: sql.map(SuggestedSql::advice),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.forced_plans.verify")];
    f
}

/// What a forced plan's failure reason says went wrong, where it says something.
#[derive(Clone, Copy)]
pub(super) enum FailureHint {
    /// NO_INDEX: an index the plan uses is gone.
    IndexGone,
    /// NO_PLAN, GENERAL_FAILURE: the plan can't be produced any more.
    PlanImpossible,
    /// TIME_OUT: compiling with it took too long.
    CompileTimeout,
}

impl FailureHint {
    pub(super) fn of(reason: &str) -> Option<FailureHint> {
        let r = reason.to_ascii_uppercase();
        if r.contains("NO_INDEX") {
            Some(FailureHint::IndexGone)
        } else if r.contains("NO_PLAN") || r.contains("GENERAL_FAILURE") {
            Some(FailureHint::PlanImpossible)
        } else if r.contains("TIME_OUT") || r.contains("TIMEOUT") {
            Some(FailureHint::CompileTimeout)
        } else {
            None
        }
    }

    pub(super) fn said_message(self) -> culprit_model::i18n::Message {
        match self {
            FailureHint::IndexGone => culprit_model::message!("check.tuning_advice.forcing_fails.hint.index_gone"),
            FailureHint::PlanImpossible => {
                culprit_model::message!("check.tuning_advice.forcing_fails.hint.plan_impossible")
            }
            FailureHint::CompileTimeout => {
                culprit_model::message!("check.tuning_advice.forcing_fails.hint.compile_timeout")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> IndexStat {
        serde_json::from_value(serde_json::json!({
            "schema": "dbo", "table": "orders", "name": "ix_orders", "kind": "nonclustered",
            "columns": ["id"], "include": ["odd.column", "a, b", "two words"], "filter": null,
            "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": false
        }))
        .unwrap()
    }

    #[test]
    fn only_an_index_that_came_after_the_forcing_is_newer_than_it() {
        const CAME: &str = "2026-10-11T12:00:00Z";
        let newer = |counters_since: Option<&str>, forced_at: Option<&str>| {
            let index = IndexStat {
                created_at_latest: Some(CAME.into()),
                counters_since: counters_since.map(Into::into),
                ..index()
            };
            appeared_after(&index, forced_at).is_some()
        };
        for forced_at in [None, Some("2026-10-10T21:59:00Z")] {
            assert!(newer(None, forced_at));
            assert!(newer(Some("2026-10-01T00:00:00Z"), forced_at));
            assert!(!newer(Some(CAME), forced_at), "only its counters started over then");
        }
        assert!(!newer(None, Some("2026-10-10T22:00:00Z")), "their time zones can differ by 14 hours");
        assert!(!newer(None, Some("2026-10-12T00:00:00Z")));
    }

    /// The IDs in it are Query Store's. Without them nobody can run it.
    #[test]
    fn a_shared_copy_keeps_the_statement_that_undoes_a_forced_plan() {
        let undo = culprit_mssql_portable::query_store_advice::Command::Unforce("815").advice("7", None);
        let undo = undo.and_then(verification_command).unwrap();
        let said = culprit_model::message!("check.tuning_advice.force.verify_undo", sql = undo);
        let shown = said.shared(PROFILE.grammar()).unwrap().render();
        assert_eq!(shown, said.render());
        assert!(shown.ends_with("EXEC sp_query_store_unforce_plan @query_id = 7, @plan_id = 815;"), "{shown}");
    }

    fn forcing_failure_title(reason: &str) -> culprit_model::i18n::Message {
        let plan = ForcedPlan {
            query_id: "55555".into(),
            plan_id: "815".into(),
            failures: 1.0,
            last_failure_reason: Some(reason.into()),
            ..ForcedPlan::default()
        };
        let failure = ForcingFails {
            plan: &plan,
            query: None,
            hint: FailureHint::of(reason),
            gone: None,
            severity: Severity::Low,
        };
        culprit_model::i18n::recipe(|| forcing_fails_words(&failure, None).title)
    }

    #[test]
    fn published_forcing_failures_keep_documented_query_store_codes() {
        use crate::workload_advice::QueryStoreFailureCode as Code;
        use culprit_model::i18n::{LanguageContext, languages};

        // sys.query_store_plan.last_force_failure_reason_desc is a native code in every locale.
        for (name, code) in [
            ("COMPILATION_ABORTED_BY_CLIENT", Code::CompilationAbortedByClient),
            ("ONLINE_INDEX_BUILD", Code::OnlineIndexBuild),
            ("OPTIMIZATION_REPLAY_FAILED", Code::OptimizationReplayFailed),
            ("INVALID_STARJOIN", Code::InvalidStarJoin),
            ("HINT_CONFLICT", Code::HintConflict),
            ("SETOPT_CONFLICT", Code::SetOptionConflict),
            ("DQ_NO_FORCING_SUPPORTED", Code::DistributedQueryForcingUnsupported),
            ("VIEW_COMPILE_FAILED", Code::ViewCompileFailed),
        ] {
            assert_eq!(Code::parse(name), Some(code));
            assert_eq!(code.as_str(), name);
            let title = forcing_failure_title(name).shared(PROFILE.grammar()).unwrap();
            assert_eq!(title.render(), format!("A forced plan for query 55555 stopped applying once ({name})"));
            for language in languages() {
                let shown = title.render_in(&LanguageContext::new(&language.code));
                assert!(shown.contains(name), "{}: {shown}", language.code);
            }
        }
    }

    #[test]
    fn published_forcing_failures_still_withhold_prose_that_mentions_a_code() {
        let title = forcing_failure_title("OPTIMIZATION_REPLAY_FAILED on tenant_private");
        assert!(title.render().contains("tenant_private"));
        let shown = title.shared(PROFILE.grammar()).unwrap();
        assert_eq!(shown.render(), "A forced plan for query 55555 stopped applying once ([redacted])");
        assert!(!serde_json::to_string(&shown).unwrap().contains("tenant_private"));
    }

    #[test]
    fn captured_output_columns_keep_their_literal_names() {
        let index = index();
        assert!(
            uncovered(&[], &index, &["id".into(), "odd.column".into(), "a, b".into(), "two words".into()]).is_empty()
        );
        assert_eq!(uncovered(&[], &index, &["uncovered.column".into()]), ["uncovered.column"]);
    }
}
