//! The report's summary: counts by category and severity, the share of database time the top findings touch, and the
//! headline sentence.

pub(crate) mod findings;
pub mod workload;

use self::findings::{FindingSummary, MIN_HEADLINE_SHARE};
use crate::plan_catalog::{CatalogIndex, CatalogIndexes};
use culprit_check_kit::workload_finding::summary_window_with;
use culprit_model::catalog::{IndexStat, TableDdl};
use culprit_model::finding::{
    CategoryCount, Finding, ForeignKeyIndex, IndexNote, PlanIndexUse, RunsSaid, SeverityCount, Summary,
};
use culprit_model::i18n::{CatalogKey, Message, MessageValue};
use culprit_model::plan::{NativePlanFacts, PlanWire};
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::workload::{PER_DAY_MIN_HOURS, QueryPositions, QueryStat, StatementCost, Workload};
use culprit_model::{Capability, EngineAccess, Profile, message};
use std::collections::HashMap;

/// Borrowed portable inputs needed to assemble a [`Summary`] without binding to Core's snapshot wrapper.
pub struct SummaryInput<'a, P, C, V, W> {
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub workload_assessment: Option<culprit_model::workload::assessment::WorkloadAssessment>,
    pub options: Option<&'a SnapshotOptions>,
    pub profile: &'static Profile,
    pub interval_window_key: Option<CatalogKey<'static>>,
    pub no_workload: Option<String>,
    pub no_workload_capability: Option<Capability>,
    pub no_workload_message: Option<Message>,
    pub index_notes: Vec<IndexNote>,
    pub index_counting: String,
    pub foreign_key_indexes: Vec<ForeignKeyIndex>,
    pub table_ddls: Vec<TableDdl>,
    pub index_usage: Vec<PlanIndexUse>,
}

/// Assemble the report's summary from portable findings and precomputed catalog projections.
pub fn summarize<'a, P, C, V, W, Facts: 'a>(
    input: SummaryInput<'a, P, C, V, W>,
    findings: impl IntoIterator<Item = &'a Finding<Facts>>,
) -> Summary {
    let findings = FindingSummary::of(input.workload, findings);
    let by_category = findings
        .by_category
        .into_iter()
        .map(|(category, count)| CategoryCount { category, count: count as u32 })
        .collect();
    let by_severity = findings
        .by_severity
        .into_iter()
        .rev()
        .map(|(severity, count)| SeverityCount { severity, count: count as u32 })
        .collect();
    let top_share = findings.impact.share;
    let n = findings.opportunities;
    let window = summary_window_with(input.workload, input.options, || input.profile, input.interval_window_key);
    // The headline's sentences, joined.
    let mut headline = Vec::new();
    let opportunities =
        || message!("summary.headline.opportunities", n = n, count = MessageValue::Digits(n.to_string()));
    match (n, top_share, &window) {
        (0, _, Some(window)) => headline.push(message!("summary.headline.nothing_over", window = window)),
        // No statements were examined: say what was.
        (0, _, None) if input.workload.is_none() => headline.push(message!("summary.headline.nothing_without_history")),
        (0, _, None) => headline.push(message!("summary.headline.nothing")),
        (_, Some(share), Some(window)) if share >= MIN_HEADLINE_SHARE => {
            headline.push(opportunities());
            headline.push(match findings.impact.cost {
                Some(cost) => message!("summary.headline.top_cost", cost = cost),
                None => message!(
                    "summary.headline.top_share",
                    share = MessageValue::Percent(share),
                    window = findings.impact.scans.as_ref().unwrap_or(window)
                ),
            });
        }
        _ => headline.push(opportunities()),
    }
    let stopped = findings.stopped;
    let (statements, findings_on) = (stopped.statements, stopped.unnamed);
    match (statements, findings_on) {
        (0, 0) => {}
        (s, 0) => headline.push(message!(
            "summary.headline.stopped_statements",
            n = s,
            count = MessageValue::Digits(s.to_string())
        )),
        (0, u) => headline.push(message!(
            "summary.headline.stopped_findings",
            n = u,
            count = MessageValue::Digits(u.to_string())
        )),
        (s, u) => headline.push(message!(
            "summary.headline.stopped_both",
            s = s,
            statements = MessageValue::Digits(s.to_string()),
            u = u,
            findings = MessageValue::Digits(u.to_string())
        )),
    }
    let takeaway_messages = if n > 0 { &headline[1..] } else { &headline[..] };
    let takeaway_message = (!takeaway_messages.is_empty()).then(|| Message::paragraph(takeaway_messages.to_vec()));
    let takeaway = takeaway_message.as_ref().map(Message::render);
    let headline_message = Message::paragraph(headline);
    let headline = headline_message.render();
    Summary {
        opportunities: n as u32,
        by_category,
        by_severity,
        top_share,
        headline,
        no_workload: input.no_workload,
        runs_said: runs_said(input.workload),
        over_scans: over_scans(input.workload),
        workload_assessment: input.workload_assessment,
        index_notes: input.index_notes,
        index_counting: input.index_counting,
        foreign_key_indexes: input.foreign_key_indexes,
        table_ddls: input.table_ddls,
        index_usage: input.index_usage,
        no_workload_capability: input.no_workload_capability,
        takeaway,
        headline_message: Some(headline_message),
        takeaway_message,
        no_workload_message: input.no_workload_message,
    }
}

/// Assemble a workload-free [`Summary`] for offline SQL lint findings (`A8`).
pub fn summarize_lint<'a, Facts: 'a>(
    all_findings: impl IntoIterator<Item = &'a Finding<Facts>>,
    none_headline: impl FnOnce() -> String,
    found_headline: impl FnOnce(usize) -> String,
) -> Summary {
    use culprit_model::Severity;
    use culprit_model::finding::Category;

    let all_findings: Vec<&'a Finding<Facts>> = all_findings.into_iter().collect();
    let opportunities = all_findings.iter().filter(|f| f.is_actionable()).count() as u32;
    let mut by_category = Vec::new();
    for category in
        [Category::Indexes, Category::Queries, Category::Maintenance, Category::Configuration, Category::Posture]
    {
        let count = all_findings.iter().filter(|f| f.is_actionable() && f.category == category).count() as u32;
        if count > 0 {
            by_category.push(CategoryCount { category, count });
        }
    }
    let mut by_severity = Vec::new();
    for severity in [Severity::High, Severity::Medium, Severity::Low] {
        let count = all_findings.iter().filter(|f| f.is_actionable() && f.severity == severity).count() as u32;
        if count > 0 {
            by_severity.push(SeverityCount { severity, count });
        }
    }
    let headline = if all_findings.is_empty() { none_headline() } else { found_headline(all_findings.len()) };
    Summary {
        opportunities,
        by_category,
        by_severity,
        top_share: None,
        headline,
        no_workload: None,
        runs_said: Vec::new(),
        over_scans: Vec::new(),
        workload_assessment: None,
        index_notes: Vec::new(),
        index_counting: String::new(),
        foreign_key_indexes: Vec::new(),
        table_ddls: Vec::new(),
        index_usage: Vec::new(),
        no_workload_capability: None,
        takeaway: None,
        headline_message: None,
        takeaway_message: None,
        no_workload_message: None,
    }
}

/// An index access carries only a query ID. It must identify one row across
/// the entire workload, even if a second observation has no captured plan.
pub fn index_usage_lookup<'a, P, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
) -> impl Fn(&str) -> Option<&'a QueryStat<P, C, V, W>> {
    let positions = QueryPositions::new(queries.iter().map(|query| query.id.as_str()));
    move |id| queries.get(positions.position(id)?)
}

/// Preserve workload ranking and the order in which distinct operations first
/// touched each catalog index. Display labels never identify an access.
pub fn index_usage<'a, F: NativePlanFacts, C, V, W>(
    owner: EngineAccess,
    database: &'a str,
    indexes: impl Iterator<Item = &'a IndexStat>,
    queries: &[QueryStat<PlanWire<F>, C, V, W>],
) -> Vec<PlanIndexUse> {
    let owner = owner.id();
    if !queries.iter().any(|query| query.plan.is_some()) {
        return Vec::new();
    }
    let lookup = index_usage_lookup(queries);
    let mut plans: Vec<_> = queries
        .iter()
        .filter_map(|query| {
            let plan = query.plan.as_ref()?.portable();
            (plan.engine == owner && lookup(&query.id).is_some()).then_some((query, plan))
        })
        .collect();
    if plans.is_empty() {
        return Vec::new();
    }
    plans.sort_by(|(left, _), (right, _)| right.total_time_ms.total_cmp(&left.total_time_ms));
    let catalog = CatalogIndexes::new(database, indexes.map(CatalogIndex::from));
    let mut uses = Vec::new();
    for (query, plan) in plans {
        let mut positions = HashMap::new();
        for node in plan.nodes() {
            let Some(index) = catalog.observed_index(node) else { continue };
            let identity = (index.schema, index.table, index.name);
            let position = positions.entry(identity).or_insert_with(|| {
                let position = uses.len();
                uses.push(PlanIndexUse {
                    schema: index.schema.to_owned(),
                    table: index.table.to_owned(),
                    index: index.name.to_owned(),
                    query_id: query.id.clone(),
                    ops: Vec::new(),
                });
                position
            });
            let ops = &mut uses[*position].ops;
            if !ops.contains(&node.op) {
                ops.push(node.op.clone());
            }
        }
    }
    uses
}

/// What Culprit's scans measured of the statements they did (`Summary::over_scans`), as every surface states it.
pub fn over_scans<P, C, V, W>(workload: Option<&Workload<P, C, V, W>>) -> Vec<StatementCost> {
    let Some(w) = workload else { return Vec::new() };
    w.queries
        .iter()
        .filter(|q| w.scans_of(q).is_some() || w.observed_activity(q).is_some())
        .map(|q| w.cost_of(q))
        .collect()
}

/// The statements whose runs a rate a day would misstate (`Summary::runs_said`), said as the brief says them: a burst
/// by when it ran, fewer runs than the window has days as a count.
pub fn runs_said<P, C, V, W>(workload: Option<&Workload<P, C, V, W>>) -> Vec<RunsSaid> {
    let Some(w) = workload else { return Vec::new() };
    w.queries
        .iter()
        .filter(|q| {
            w.cadence(q).is_burst()
                || (w.measurement_hours().is_some_and(|hours| hours >= PER_DAY_MIN_HOURS)
                    && w.runs_per_day_of(q).is_none())
        })
        .map(|q| RunsSaid { query: q.id.clone(), runs: w.cost_of(q).runs })
        .collect()
}
