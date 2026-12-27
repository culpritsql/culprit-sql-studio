//! Split a compatible chain once. A comparison may use only the last part of the window,
//! while the complete workload still includes every qualified preceding interval.
use super::super::{
    comparison::{PeriodSelection, RULES_VERSION},
    history::{HistoryPlan, HistoryPopulation, index::RemoteStatistics},
    invalid,
    merge::WindowRuntime,
};
use super::{HistoryDomain, WindowPart};
use culprit_model::{
    Result,
    changes::{CompareOptions, compare_queries},
    locate_error,
};
use culprit_protocol::{CollectedWindowInput, PublishedResourceWindow, collected_window::CollectedWindowComparison};

type Compared<Population, Identity> = (Population, CollectedWindowComparison<Identity>);

impl<'a, D: HistoryDomain, Catalog> WindowPart<'a, D, Catalog> {
    pub(super) fn compare<Identity>(
        mut parts: Vec<Self>,
        observed: &PublishedResourceWindow,
        inputs: &[CollectedWindowInput],
        parse: impl Fn(&str) -> Result<Option<HistoryPlan<D>>>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Compared<HistoryPopulation<D>, Identity>> {
        let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
        let engine = first.source.catalog.engine;
        let mut comparison = CollectedWindowComparison {
            rules_version: RULES_VERSION.into(),
            baseline_inputs: vec![],
            recent_inputs: vec![],
            changes: None,
            gaps: vec![],
        };
        let Some(periods) = PeriodSelection::select(
            inputs.iter(),
            observed,
            first.source.history.source().qualified(),
            &first.prepared.population,
            &mut comparison.gaps,
        )?
        else {
            return Ok((Self::merge(parts, observed, &parse)?, comparison));
        };
        let native = Self::runtime(&parts)?;
        let recent = parts.split_off(periods.recent);
        let baseline = parts.split_off(periods.baseline);
        comparison.baseline_inputs =
            inputs[periods.baseline..periods.recent].iter().map(|input| input.original.clone()).collect();
        comparison.recent_inputs = inputs[periods.recent..].iter().map(|input| input.original.clone()).collect();
        check()?;
        let before = Self::merge(baseline, &periods.before, &parse)?;
        check()?;
        let after = Self::merge(recent, &periods.after, &parse)?;
        // These are always native intervals, never a connection or a terminal query log.
        comparison.changes = periods
            .measurements(&before, &after, &mut comparison.gaps)?
            .map(|data| compare_queries("", engine, None, data, &CompareOptions::default()));
        let mut populations = Vec::new();
        if !parts.is_empty() {
            check()?;
            let prior = PublishedResourceWindow { from: observed.from.clone(), until: periods.before.from.clone() };
            populations.push(Self::merge(parts, &prior, &parse)?);
        }
        populations.extend([before, after]);
        check()?;
        Ok((native.merge(populations, observed, parse)?, comparison))
    }

    fn merge(
        parts: Vec<Self>,
        observed: &PublishedResourceWindow,
        parse: &impl Fn(&str) -> Result<Option<HistoryPlan<D>>>,
    ) -> Result<HistoryPopulation<D>> {
        Self::runtime(&parts)?.merge(parts.into_iter().map(|part| part.prepared), observed, parse)
    }

    fn runtime(parts: &[Self]) -> Result<WindowRuntime<'a, RemoteStatistics<D>>> {
        let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
        let mut runtime = WindowRuntime::new(first.source.history.source(), first.prepared.population.clone());
        for part in parts {
            runtime = runtime.include(&part.prepared.query_inputs, &part.source.history)?;
        }
        Ok(runtime)
    }
}
