//! A section may join only adjoining intervals of one qualified population and catalog.
//! Native definitions stay borrowed. An available body can contradict a prior body with
//! the same key, but a missing body cannot establish a conflict or repair a missing ID.
use super::history::index::{HistoryDomain, QueryHistory};
use super::{PreparedPopulation, invalid, time};
use chrono::{DateTime, FixedOffset};
use culprit_model::{Result, derived_diagnosis::CollectedQueryPopulation, locate_error};
use culprit_protocol::{
    CollectedWindowGap, CollectedWindowInput, TelemetryStream, derived_diagnosis::DerivedInputReference,
};
use std::collections::BTreeMap;
use std::rc::Rc;

mod comparison;

pub struct WindowPart<'a, D: HistoryDomain, W, C> {
    pub history: Rc<QueryHistory<'a, D>>,
    pub prepared: PreparedPopulation<W>,
    pub input: CollectedWindowInput,
    pub catalog_inputs: Vec<DerivedInputReference>,
    pub catalog: C,
    from: DateTime<FixedOffset>,
    until: DateTime<FixedOffset>,
}

pub struct PopulationWindows<'a, D: HistoryDomain, W, C> {
    groups: BTreeMap<Vec<u8>, Vec<WindowPart<'a, D, W, C>>>,
}

impl<D: HistoryDomain, W, C> Default for PopulationWindows<'_, D, W, C> {
    fn default() -> Self {
        Self { groups: BTreeMap::new() }
    }
}

impl<'a, D: HistoryDomain, W, C> PopulationWindows<'a, D, W, C> {
    pub fn include(
        &mut self,
        query: Rc<QueryHistory<'a, D>>,
        prepared: PreparedPopulation<W>,
        catalog_inputs: &[DerivedInputReference],
        catalog: C,
        gaps: &mut Vec<CollectedWindowGap>,
    ) -> Result<()> {
        let original = query.original();
        let source = query.source();
        let history = source.history;
        let receipt = original.original();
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
            catalog_inputs,
            (!qualified).then_some(receipt),
        ))
        .map_err(|_| locate_error!(invalid()))?;
        let input = CollectedWindowInput {
            original: receipt.clone(),
            interval: history.interval.clone(),
            runtime_rows: original.captured_rows(TelemetryStream::QueryRuntime),
            wait_rows: original.captured_rows(TelemetryStream::QueryWaits),
            read_complete: original.is_read_complete(),
            queries: prepared.query_inputs.clone(),
        };
        let from = time(&input.interval.from)?;
        let until = time(&input.interval.until)?;
        if until <= from {
            return Err(locate_error!(invalid()));
        }
        self.groups.entry(key).or_default().push(WindowPart {
            history: query,
            prepared,
            input,
            catalog_inputs: catalog_inputs.to_vec(),
            catalog,
            from,
            until,
        });
        Ok(())
    }

    pub fn groups(self) -> impl Iterator<Item = Vec<WindowPart<'a, D, W, C>>> {
        self.groups.into_values()
    }
}

impl<'a, D: HistoryDomain, W, C> WindowPart<'a, D, W, C> {
    /// An interval can span several shorter ones. Keep the latest end of the entire
    /// overlapping component, and allow the next interval to touch that end exactly.
    pub fn chains(mut parts: Vec<Self>, gaps: &mut Vec<CollectedWindowGap>) -> Vec<Vec<Self>> {
        parts.sort_by_key(|part| part.from);
        let mut ordered = parts.into_iter().peekable();
        let mut chains = Vec::new();
        let mut current: Vec<Self> = Vec::new();
        let mut known = BTreeMap::new();
        while let Some(part) = ordered.next() {
            if ordered.peek().is_some_and(|next| next.from < part.until) {
                if !current.is_empty() {
                    chains.push(std::mem::take(&mut current));
                }
                known.clear();
                let mut through = part.until;
                let mut overlaps = vec![part];
                while let Some(next) = ordered.next_if(|next| next.from < through) {
                    through = through.max(next.until);
                    overlaps.push(next);
                }
                Self::isolate(overlaps, gaps, &mut chains);
                continue;
            }

            let bodies = part.history.available_definitions().collect::<Vec<_>>();
            let conflict = bodies.iter().any(|(key, value)| known.get(key).is_some_and(|old| old != value));
            if conflict {
                let originals = current.iter().chain([&part]).map(|item| item.input.original.clone()).collect();
                gaps.push(CollectedWindowGap::ConflictingDefinition { originals });
            }
            if conflict || current.last().is_some_and(|previous| previous.until != part.from) {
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
        let originals = || overlaps.iter().map(|item| item.input.original.clone()).collect();
        gaps.push(CollectedWindowGap::OverlappingIntervals { originals: originals() });
        let mut known = BTreeMap::new();
        let conflict = overlaps
            .iter()
            .flat_map(|part| part.history.available_definitions())
            .any(|(key, body)| known.insert(key, body).is_some_and(|old| old != body));
        if conflict {
            gaps.push(CollectedWindowGap::ConflictingDefinition { originals: originals() });
        }
        chains.extend(overlaps.into_iter().map(|part| vec![part]));
    }
}
