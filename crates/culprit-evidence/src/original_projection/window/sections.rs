//! A section may join only adjoining intervals of one qualified population and catalog.
//! Native definitions stay borrowed. An available body can contradict a prior body with
//! the same key, but a missing body cannot establish a conflict or repair a missing ID.
use super::history::index::{HistoryDomain, HistoryInput, QueryHistory};
use super::{
    history::{HistoryPlan, HistoryPopulation},
    invalid, time,
};
use chrono::{DateTime, Utc};
use culprit_model::{
    Engine, Result,
    derived_diagnosis::{CollectedQueryPopulation, runtime::CapturedTotals},
    locate_error,
    workload::{
        family::RecordedInterval,
        share::{RankedStatements, RecognizedStatements},
    },
};
use culprit_protocol::{
    CollectedWindowGap, CollectedWindowInput, CollectedWindowSupersession, PublishedResourceWindow, TelemetryStream,
    derived_diagnosis::DerivedInputReference,
};
use std::collections::BTreeMap;
use std::rc::Rc;

mod comparison;
mod report;

/// The host binds catalog evidence and parsing to the admitted native owner.
pub struct WindowCatalog<C> {
    pub engine: Engine,
    pub inputs: Vec<DerivedInputReference>,
    pub context: C,
}

struct WindowSource<'a, D: HistoryDomain, C> {
    history: QueryHistory<'a, D>,
    catalog: WindowCatalog<C>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
}

struct WindowPart<'a, D: HistoryDomain, C> {
    source: Rc<WindowSource<'a, D, C>>,
    prepared: HistoryPopulation<D>,
}

/// Which statements did most of the work. The checks decide that, and ask the engine what its hashes and keys mean.
pub trait StatementRanking {
    /// Every statement of one interval. `None` if the engine can't tell its statements apart.
    fn recognize(&self, owner: Engine, interval: RecordedInterval<'_>) -> Option<RecognizedStatements>;
    /// The main ones of intervals that follow each other, the oldest first.
    fn rank(&self, intervals: Vec<RankedStatements>) -> Result<Option<RankedStatements>>;
}

/// Only the selected, admitted intervals may form a series. A caller supplies the
/// concrete plan and catalog owners but cannot replace individual measurements.
pub struct SelectedWindow<'a, D: HistoryDomain> {
    pub(super) inputs: Vec<HistoryInput<'a, D>>,
    pub(super) requested: PublishedResourceWindow,
    pub(super) superseded: Vec<CollectedWindowSupersession>,
    pub(super) gaps: Vec<CollectedWindowGap>,
}

impl<'a, D: HistoryDomain, Context> WindowPart<'a, D, Context> {
    fn include(
        groups: &mut BTreeMap<Vec<u8>, Vec<Self>>,
        query: QueryHistory<'a, D>,
        catalog: WindowCatalog<Context>,
        parse: impl Fn(&str) -> Result<Option<HistoryPlan<D>>>,
        ranking: &impl StatementRanking,
        gaps: &mut Vec<CollectedWindowGap>,
    ) -> Result<()> {
        let receipt = query.original().original();
        let source = query.source();
        let history = source.history;
        let from = time(&history.interval.from)?;
        let until = time(&history.interval.until)?;
        if until <= from {
            return Err(locate_error!(invalid()));
        }
        let capture = Rc::new(WindowSource { history: query, catalog, from, until });
        let owner = capture.catalog.engine;
        for prepared in capture.history.prepare(owner, parse, |interval| ranking.recognize(owner, interval))? {
            let prepared = prepared?;
            if prepared.population == CollectedQueryPopulation::Unknown {
                gaps.push(CollectedWindowGap::UnknownPopulation { original: receipt.clone() });
            }
            // Preserve the published ordering and keep unqualified or unknown populations isolated.
            let qualified = source.qualifies_population(&prepared.population);
            let key = serde_json::to_vec(&(
                &receipt.source_scope_id,
                &prepared.population,
                &history.waits,
                &history.population_binding,
                &history.dimensions,
                &capture.catalog.inputs,
                (!qualified).then_some(receipt),
            ))
            .map_err(|_| locate_error!(invalid()))?;
            groups.entry(key).or_default().push(WindowPart { source: capture.clone(), prepared });
        }
        Ok(())
    }

    /// Every statement of each interval. `None` if those of one interval aren't known, because then nobody can say which
    /// ones did most of the work of them all.
    fn take_statements(parts: &mut [Self]) -> Option<Vec<RankedStatements>> {
        let statements = |part: &mut Self| match &mut part.prepared.workload {
            Some(workload) => workload.contributors.take(),
            None => {
                let empty = part.prepared.totals.as_ref().is_some_and(CapturedTotals::is_empty);
                let interval = &part.source.history.source().history.interval;
                empty.then(|| RankedStatements::without_work(interval.clone()))
            }
        };
        parts.iter_mut().map(statements).collect()
    }

    fn input(&self) -> CollectedWindowInput {
        let original = self.source.history.original();
        CollectedWindowInput {
            original: original.original().clone(),
            interval: self.source.history.source().history.interval.clone(),
            runtime_rows: original.captured_rows(TelemetryStream::QueryRuntime),
            wait_rows: original.captured_rows(TelemetryStream::QueryWaits),
            read_complete: original.is_read_complete(),
            queries: self.prepared.query_inputs.clone(),
        }
    }

    /// An interval can span several shorter ones. Keep the latest end of the entire
    /// overlapping component, and allow the next interval to touch that end exactly.
    fn chains(mut parts: Vec<Self>, gaps: &mut Vec<CollectedWindowGap>) -> Vec<Vec<Self>> {
        parts.sort_by_key(|part| part.source.from);
        let mut ordered = parts.into_iter().peekable();
        let mut chains = Vec::new();
        let mut current: Vec<Self> = Vec::new();
        let mut known = BTreeMap::new();
        while let Some(part) = ordered.next() {
            if ordered.peek().is_some_and(|next| next.source.from < part.source.until) {
                if !current.is_empty() {
                    chains.push(std::mem::take(&mut current));
                }
                known.clear();
                let mut through = part.source.until;
                let mut overlaps = vec![part];
                while let Some(next) = ordered.next_if(|next| next.source.from < through) {
                    through = through.max(next.source.until);
                    overlaps.push(next);
                }
                Self::isolate(overlaps, gaps, &mut chains);
                continue;
            }

            let bodies = part.source.history.available_definitions().collect::<Vec<_>>();
            let conflict = bodies.iter().any(|(key, value)| known.get(key).is_some_and(|old| old != value));
            if conflict {
                let originals = current
                    .iter()
                    .chain([&part])
                    .map(|item| item.source.history.original().original().clone())
                    .collect();
                gaps.push(CollectedWindowGap::ConflictingDefinition { originals });
            }
            if conflict || current.last().is_some_and(|previous| previous.source.until != part.source.from) {
                chains.push(std::mem::take(&mut current));
                known.clear();
            }
            known.extend(bodies);
            current.push(part);
        }
        if !current.is_empty() {
            chains.push(current);
        }
        chains
    }

    fn isolate(overlaps: Vec<Self>, gaps: &mut Vec<CollectedWindowGap>, chains: &mut Vec<Vec<Self>>) {
        let originals = || overlaps.iter().map(|item| item.source.history.original().original().clone()).collect();
        gaps.push(CollectedWindowGap::OverlappingIntervals { originals: originals() });
        let mut known = BTreeMap::new();
        let conflict = overlaps
            .iter()
            .flat_map(|part| part.source.history.available_definitions())
            .any(|(key, body)| known.insert(key, body).is_some_and(|old| old != body));
        if conflict {
            gaps.push(CollectedWindowGap::ConflictingDefinition { originals: originals() });
        }
        chains.extend(overlaps.into_iter().map(|part| vec![part]));
    }
}
