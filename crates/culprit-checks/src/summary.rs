//! The report's summary: counts by category and severity, the share of database time the top findings touch, and the
//! headline sentence.

pub mod workload;

use culprit_check_kit::workload_finding::{
    summary_window_with, top_findings_cost_message, top_findings_scans_message, top_findings_share,
};
use culprit_model::catalog::TableDdl;
use culprit_model::finding::{
    Category, CategoryCount, Finding, ForeignKeyIndex, IndexNote, PlanIndexUse, RunsSaid, SeverityCount, Summary,
};
use culprit_model::i18n::{CatalogKey, Message, MessageValue};
use culprit_model::snapshot_options::SnapshotOptions;
use culprit_model::workload::{PER_DAY_MIN_HOURS, StatementCost, Workload};
use culprit_model::{Capability, Profile, Severity, message};

/// Borrowed portable inputs needed to assemble a [`Summary`] without binding to Core's snapshot wrapper.
pub struct SummaryInput<'a, P, C, V, W, T> {
    pub workload: Option<&'a Workload<P, C, V, W, T>>,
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
pub fn summarize<'a, P, C, V, W, T, Facts: 'a>(
    input: SummaryInput<'a, P, C, V, W, T>,
    findings: impl IntoIterator<Item = &'a Finding<Facts>> + Clone,
) -> Summary {
    let items: Vec<&'a Finding<Facts>> = findings.clone().into_iter().collect();
    let mut by_category: Vec<CategoryCount> = Vec::new();
    for category in
        [Category::Indexes, Category::Queries, Category::Maintenance, Category::Configuration, Category::Posture]
    {
        let count = items.iter().filter(|f| f.is_actionable() && f.category == category).count() as u32;
        if count > 0 {
            by_category.push(CategoryCount { category, count });
        }
    }
    let by_severity = [Severity::High, Severity::Medium, Severity::Low]
        .into_iter()
        .map(|severity| SeverityCount {
            severity,
            count: items.iter().filter(|f| f.is_actionable() && f.severity == severity).count() as u32,
        })
        .filter(|c| c.count > 0)
        .collect();

    let top_share = top_findings_share(input.workload, items.iter().copied());
    // Over Culprit's scans where they measured every statement behind it, as the findings say it.
    let scans = top_findings_scans_message(input.workload, items.iter().copied());
    let cost = top_findings_cost_message(input.workload, items.iter().copied());
    let n = items.iter().filter(|f| f.is_actionable()).count();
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
        (_, Some(share), Some(window)) if share >= 0.05 => {
            headline.push(opportunities());
            headline.push(match cost {
                Some(cost) => message!("summary.headline.top_cost", cost = cost),
                None => message!(
                    "summary.headline.top_share",
                    share = MessageValue::Percent(share),
                    window = scans.as_ref().unwrap_or(window)
                ),
            });
        }
        _ => headline.push(opportunities()),
    }
    let stopped = Stopped::of(items.iter().copied());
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

/// What Culprit's scans measured of the statements they did (`Summary::over_scans`), as every surface states it.
pub fn over_scans<P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>) -> Vec<StatementCost> {
    let Some(w) = workload else { return Vec::new() };
    w.queries
        .iter()
        .filter(|q| w.scans_of(q).is_some() || w.observed_activity(q).is_some())
        .map(|q| w.cost_of(q))
        .collect()
}

/// The statements whose runs a rate a day would misstate (`Summary::runs_said`), said as the brief says them: a burst
/// by when it ran, fewer runs than the window has days as a count.
pub fn runs_said<P, C, V, W, T>(workload: Option<&Workload<P, C, V, W, T>>) -> Vec<RunsSaid> {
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

/// The statements behind findings that stopped running, counted as statements: one statement with a heavy-query and an
/// unstable-query finding is one. A finding that names none (an index the optimizer stopped asking for) is counted on
/// its own.
pub struct Stopped {
    /// Distinct statements the inactive findings name.
    pub statements: usize,
    /// Inactive findings that name no statement.
    pub unnamed: usize,
}

impl Stopped {
    pub fn of<'a, Facts: 'a>(findings: impl IntoIterator<Item = &'a Finding<Facts>>) -> Stopped {
        let inactive: Vec<&'a Finding<Facts>> = findings.into_iter().filter(|f| f.inactive).collect();
        let mut ids: Vec<&str> = inactive.iter().flat_map(|f| f.queries.iter().map(|r| r.id.as_str())).collect();
        ids.sort_unstable();
        ids.dedup();
        Stopped { statements: ids.len(), unnamed: inactive.iter().filter(|f| f.queries.is_empty()).count() }
    }
}
