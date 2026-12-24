//! Judge which queries got slower between two windows of one archived database, by the rule that compares two periods.
//! Each window was read on its own, so a query is judged only inside an execution population that both of them hold.
use super::WarehouseWindowReport;
use crate::{CollectedQueryWindowAnalysis, CollectedWindowSection};
use culprit_model::{
    Engine, Result, Roster,
    changes::{Changes, CompareOptions, PeriodData, PeriodStats, QueryChange, QueryPeriods, compare_queries},
    derived_diagnosis::{CollectedAnalysisLimit as Limit, CollectedQueryPopulation, CollectedRuntimeTimeTotal},
    error_detail::DeliveryProblem,
    t,
    workload::TimelineSource,
};
use culprit_protocol::{
    CollectedComparisonGap as Gap, WarehouseWindowComparison, WarehouseWindowComparisonQuery, WarehouseWindowGap,
    WindowPopulationComparison,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    mem::{Discriminant, discriminant},
};

/// The caller read each of [`WarehouseWindowComparisonQuery::windows`] within the limits of one window.
pub fn compare_archived_windows(
    request: WarehouseWindowComparisonQuery,
    baseline: &WarehouseWindowReport,
    recent: &WarehouseWindowReport,
    roster: &Roster,
) -> Result<WarehouseWindowComparison> {
    let (Some(before), Some(after)) = (baseline.workload.analysis(), recent.workload.analysis()) else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    let populations = compare_populations(before, after, roster)?;
    // Only query history was asked for, so an original that no published answer covers takes nothing from this one.
    let reads = baseline.gaps.iter().chain(&recent.gaps);
    let reads = reads.filter(|gap| !matches!(gap, WarehouseWindowGap::RawWithoutPublishedAnalysis { .. }));
    let mut qualifications: Vec<String> = Vec::new();
    for text in reads.map(WarehouseWindowGap::explanation) {
        if !qualifications.contains(&text) {
            qualifications.push(text);
        }
    }
    if !(baseline.discovery_complete && recent.discovery_complete) {
        qualifications.push(t!("window.reader.partial"));
    }
    qualifications.extend(once_per_kind(before.gaps.iter().chain(&after.gaps)).map(|gap| gap.explanation()));
    let compared = populations.iter().flat_map(|population| &population.gaps);
    qualifications.extend(once_per_kind(compared).map(Gap::explanation));
    Ok(WarehouseWindowComparison { request, populations, qualifications })
}

fn once_per_kind<'a, G: 'a>(gaps: impl Iterator<Item = &'a G>) -> impl Iterator<Item = &'a G> {
    let mut told: HashSet<Discriminant<G>> = HashSet::new();
    gaps.filter(move |gap| told.insert(discriminant(*gap)))
}

/// One entry for each execution population that either window holds. Their work is never added together.
fn compare_populations(
    before: &CollectedQueryWindowAnalysis,
    after: &CollectedQueryWindowAnalysis,
    roster: &Roster,
) -> Result<Vec<WindowPopulationComparison>> {
    let mut output: Vec<WindowPopulationComparison> = Vec::new();
    let mut compared: Vec<&CollectedWindowSection> = Vec::new();
    for section in before.sections.iter().chain(&after.sections) {
        if compared.iter().any(|other| same_population(other, section)) {
            continue;
        }
        compared.push(section);
        let (before, after) = (Period::of(before, section), Period::of(after, section));
        let mut gaps = Vec::new();
        output.push(WindowPopulationComparison {
            queries: judge(roster.require(&section.engine)?, &before, &after, &mut gaps),
            engine: section.engine.clone(),
            population: section.population.clone(),
            gaps,
        });
    }
    Ok(output)
}

fn same_population(a: &CollectedWindowSection, b: &CollectedWindowSection) -> bool {
    a.engine == b.engine && a.scope_id == b.scope_id && a.population == b.population
}

/// `None` when the two windows can't be compared for this population, with the reasons in `gaps`.
fn judge(engine: Engine, before: &Period, after: &Period, gaps: &mut Vec<Gap>) -> Option<Vec<QueryChange>> {
    if before.sections.is_empty() || after.sections.is_empty() {
        gaps.push(Gap::PopulationMissingFromWindow);
    }
    let sections = || before.sections.iter().chain(&after.sections);
    if sections().any(|section| !section.native_scope_qualified) {
        gaps.push(Gap::UnqualifiedScope);
    }
    if sections().any(|section| section.population == CollectedQueryPopulation::Unknown) {
        gaps.push(Gap::UnknownPopulation);
    }
    if sections().flat_map(|section| &section.inputs).any(|input| !input.read_complete) {
        gaps.push(Gap::IncompleteOriginal);
    }
    if before.overlaps() || after.overlaps() {
        gaps.push(Gap::TooFewIntervals);
    }
    if !gaps.is_empty() {
        return None;
    }
    let (Some(baseline_total), Some(recent_total)) = (before.total(), after.total()) else {
        gaps.push(Gap::MissingRuntimeDenominator);
        return None;
    };
    if sections().flat_map(|section| &section.analysis.limitations).any(|limitation| left_out(limitation.reason)) {
        gaps.push(Gap::IncompleteQueryProjection);
    }
    let data = PeriodData {
        source: TimelineSource::NativeIntervals,
        baseline_total,
        recent_total,
        baseline_coverage: 1.0,
        // Time may be missing between the sections of a window, so a query without a run there is only unobserved.
        recent_coverage: None,
        queries: query_periods(&before.queries(), &after.queries(), gaps),
        ..Default::default()
    };
    // The periods' own summary is left out: time between two sections of a window would read as time without work.
    let changes: Changes<()> = compare_queries("", engine, None, data, &CompareOptions::default());
    Some(changes.queries)
}

/// These left a statement out of its section's workload, so a slower one may be missing from the answer.
fn left_out(reason: Limit) -> bool {
    matches!(
        reason,
        Limit::MissingQueryDefinition
            | Limit::QueryTextUnavailable
            | Limit::UnknownStatementOrigin
            | Limit::CounterPrecision
            | Limit::RuntimeBounds
            | Limit::DurationUnavailable
    )
}

/// A source that lost its history can give a statement's number to other SQL, so the text identifies it too.
type Statement<'a> = (&'a str, &'a str, Option<&'a str>);

/// One window's sections of a single execution population.
struct Period<'a> {
    sections: Vec<&'a CollectedWindowSection>,
}

impl<'a> Period<'a> {
    fn of(window: &'a CollectedQueryWindowAnalysis, section: &CollectedWindowSection) -> Self {
        Self { sections: window.sections.iter().filter(|other| same_population(other, section)).collect() }
    }

    /// The work of overlapping sections would count twice. Their bounds are canonical, so the text sorts by time.
    fn overlaps(&self) -> bool {
        let mut observed: Vec<_> =
            self.sections.iter().map(|section| (&section.observed.from, &section.observed.until)).collect();
        observed.sort_unstable();
        observed.windows(2).any(|pair| pair[1].0 < pair[0].1)
    }

    fn total(&self) -> Option<PeriodStats> {
        self.sections.iter().try_fold(PeriodStats::measured(0.0, 0.0), |mut total, section| {
            let runtime = section.analysis.runtime_totals.as_ref()?;
            let CollectedRuntimeTimeTotal::Complete { total_ms } = runtime.duration else { return None };
            total.add(&PeriodStats::measured(runtime.executions.parse().ok()?, total_ms));
            Some(total)
        })
    }

    fn queries(&self) -> BTreeMap<Statement<'a>, PeriodStats> {
        let mut output = BTreeMap::new();
        let workloads = self.sections.iter().filter_map(|section| section.analysis.workload.as_ref());
        for query in workloads.flat_map(|workload| &workload.queries) {
            let measured = PeriodStats {
                min_ms: query.spread.as_ref().and_then(|spread| spread.min_ms),
                max_ms: query.max_time_ms,
                ..PeriodStats::measured(query.executions, query.total_time_ms)
            };
            output
                .entry((query.id.as_str(), query.text.as_str(), query.object_name.as_deref()))
                .and_modify(|stats: &mut PeriodStats| stats.add(&measured))
                .or_insert(measured);
        }
        output
    }
}

fn query_periods(
    before: &BTreeMap<Statement<'_>, PeriodStats>,
    after: &BTreeMap<Statement<'_>, PeriodStats>,
    gaps: &mut Vec<Gap>,
) -> Vec<QueryPeriods> {
    let statements: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
    let mut output = Vec::with_capacity(statements.len());
    for statement @ (id, text, object_name) in statements {
        let (baseline, recent) = (before.get(&statement).cloned(), after.get(&statement).cloned());
        let untracked = (baseline.is_none() || recent.is_none()).then(|| {
            gaps.push(Gap::QueryMissingFromPeriod { query_id: id.into() });
            culprit_model::message!("core.changes.reason.native_intervals").into()
        });
        output.push(QueryPeriods {
            query_id: id.into(),
            text: text.into(),
            object_name: object_name.map(Into::into),
            baseline,
            recent,
            untracked,
            ..Default::default()
        });
    }
    output
}

#[cfg(test)]
mod tests;
