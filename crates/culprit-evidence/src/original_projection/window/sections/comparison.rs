//! Split a compatible chain once. A comparison may use only the last part of the window,
//! while the complete workload still includes every qualified preceding interval.
use super::super::{
    MeasuredWorkload, Population,
    comparison::{PeriodSelection, RULES_VERSION},
    invalid,
    merge::WindowRuntime,
};
use super::{HistoryDomain, WindowPart};
use culprit_model::{
    ResolvedEngine, Result,
    changes::{CompareOptions, compare_queries},
    engine_access::EngineAccess,
    locate_error,
    plan::{NativePlanFacts, PlanWire},
    waits::{RecordedWait, WaitStat},
};
use culprit_protocol::{PublishedResourceWindow, collected_window::CollectedWindowComparison};

type Compared<Population, Identity> = (Population, CollectedWindowComparison<Identity>);

impl<'a, D, F, C, R, W, Catalog> WindowPart<'a, D, MeasuredWorkload<PlanWire<F>, C, R, W>, Catalog>
where
    D: HistoryDomain,
    F: NativePlanFacts,
    C: Clone,
    R: Clone,
    W: Clone + RecordedWait + From<WaitStat>,
{
    pub fn compare<Identity>(
        mut parts: Vec<Self>,
        observed: &PublishedResourceWindow,
        engine: ResolvedEngine,
        parse: impl Fn(&str) -> Result<Option<PlanWire<F>>>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Compared<Population<PlanWire<F>, C, R, W>, Identity>> {
        let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
        let owner = EngineAccess::admitted(engine);
        for part in &parts {
            check()?;
            owner.require_owner(&part.history.database().engine)?;
        }
        let mut comparison = CollectedWindowComparison {
            rules_version: RULES_VERSION.into(),
            baseline_inputs: vec![],
            recent_inputs: vec![],
            changes: None,
            gaps: vec![],
        };
        let Some(periods) = PeriodSelection::select(
            parts.iter().map(|part| &part.input),
            observed,
            first.history.source().qualified(),
            &first.prepared.population,
            &mut comparison.gaps,
        )?
        else {
            return Ok((Self::merge(parts, observed, &parse)?, comparison));
        };
        let native = Self::runtime(&parts)?;
        let recent = parts.split_off(periods.recent);
        let baseline = parts.split_off(periods.baseline);
        comparison.baseline_inputs = baseline.iter().map(|part| part.input.original.clone()).collect();
        comparison.recent_inputs = recent.iter().map(|part| part.input.original.clone()).collect();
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
        parse: &impl Fn(&str) -> Result<Option<PlanWire<F>>>,
    ) -> Result<Population<PlanWire<F>, C, R, W>> {
        Self::runtime(&parts)?.merge(parts.into_iter().map(|part| part.prepared), observed, parse)
    }

    fn runtime(parts: &[Self]) -> Result<WindowRuntime<'a, D::Pages>> {
        let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
        let mut runtime = WindowRuntime::new(first.history.source(), first.prepared.population.clone());
        for part in parts {
            runtime = runtime.include(&part.input, &part.history)?;
        }
        Ok(runtime)
    }
}
