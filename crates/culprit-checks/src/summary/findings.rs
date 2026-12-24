//! The same actionable findings lead the report and the dashboard. Count each named
//! statement once even when several checks found work on it.

use culprit_check_kit::workload_finding::query_cost;
use culprit_model::{
    Severity,
    finding::{Category, Finding},
    i18n::Message,
    workload::{QueryStat, ScanSpan, Workload},
};
use std::collections::{BTreeMap, HashSet};

const TOP_FINDINGS: usize = 3;
pub(crate) const MIN_HEADLINE_SHARE: f64 = 0.05;

pub(crate) struct FindingSummary<'a, Facts> {
    pub(super) by_category: BTreeMap<Category, usize>,
    pub(crate) by_severity: BTreeMap<Severity, usize>,
    pub(crate) opportunities: usize,
    pub(crate) context: usize,
    pub(crate) stopped: Stopped,
    pub(crate) top: Vec<&'a Finding<Facts>>,
    pub(crate) impact: TopImpact,
}

#[derive(Default)]
pub(crate) struct Stopped {
    pub(crate) count: usize,
    pub(crate) statements: usize,
    pub(crate) unnamed: usize,
    pub(crate) by_first_scan: bool,
}

impl<'a, Facts> FindingSummary<'a, Facts> {
    pub(crate) fn of<P, C, V, W>(
        workload: Option<&Workload<P, C, V, W>>,
        findings: impl IntoIterator<Item = &'a Finding<Facts>>,
    ) -> Self {
        let mut by_category = BTreeMap::new();
        let mut by_severity = BTreeMap::new();
        let mut opportunities = 0;
        let mut context = 0;
        let mut top = Vec::new();
        let mut stopped = Stopped { by_first_scan: workload.is_some(), ..Stopped::default() };
        let mut statements = HashSet::new();
        for finding in findings {
            if finding.is_actionable() {
                opportunities += 1;
                *by_category.entry(finding.category).or_default() += 1;
                *by_severity.entry(finding.severity).or_default() += 1;
                if top.len() < TOP_FINDINGS {
                    top.push(finding);
                }
            } else if finding.inactive {
                stopped.count += 1;
                if finding.queries.is_empty() {
                    stopped.unnamed += 1;
                }
                statements.extend(finding.queries.iter().map(|query| query.id.as_str()));
                stopped.by_first_scan = stopped.by_first_scan
                    && workload.zip(finding.last_seen.as_ref()).is_some_and(|(workload, last)| {
                        culprit_check_kit::evidence::last_ran_by_first_scan(workload, last.as_str())
                    });
            } else {
                context += 1;
            }
        }
        stopped.statements = statements.len();
        let impact = TopImpact::of(workload, &top);
        Self { by_category, by_severity, opportunities, context, stopped, top, impact }
    }
}

#[derive(Default)]
pub(crate) struct TopImpact {
    pub(crate) share: Option<f64>,
    pub(crate) cost: Option<Message>,
    pub(super) scans: Option<Message>,
}

impl TopImpact {
    fn of<P, C, V, W, Facts>(workload: Option<&Workload<P, C, V, W>>, top: &[&Finding<Facts>]) -> Self {
        let Some(workload) = workload else { return Self::default() };
        let ids: HashSet<_> = top.iter().flat_map(|f| f.queries.iter().map(|q| q.id.as_str())).collect();
        if ids.is_empty() {
            return Self::default();
        }
        let positions = workload.query_positions();
        let Some(mut rows) = ids.into_iter().map(|id| positions.position(id)).collect::<Option<Vec<_>>>() else {
            return Self::default();
        };
        // Preserve the workload order when adding floating-point measurements.
        rows.sort_unstable();
        let queries: Vec<_> = rows.into_iter().map(|position| &workload.queries[position]).collect();
        let Some(cost) = query_cost(workload, &queries) else { return Self::default() };
        let scans = if cost.amount.is_none() {
            longest_scan_span(workload, queries).map(|span| span.phrase_message())
        } else {
            None
        };
        Self { share: Some(cost.share), cost: cost.amount, scans }
    }
}

/// A common scan period can be named only when every statement was measured.
pub(crate) fn longest_scan_span<'a, P: 'a, C: 'a, V: 'a, W: 'a>(
    workload: &Workload<P, C, V, W>,
    queries: impl IntoIterator<Item = &'a QueryStat<P, C, V, W>>,
) -> Option<ScanSpan> {
    let mut longest: Option<ScanSpan> = None;
    for query in queries {
        let span = workload.scans_of(query)?;
        if longest.as_ref().is_none_or(|current| span.hours.total_cmp(&current.hours).is_ge()) {
            longest = Some(span);
        }
    }
    longest
}
