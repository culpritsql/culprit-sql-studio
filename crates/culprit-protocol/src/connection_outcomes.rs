//! Validate and rate an original source population with the caller's admitted connection-counter profile.
use crate::{CollectionBudget, CollectionTarget, ObservationReadContext};
use culprit_model::{
    MeasurementScope, ObservationBounds, SourceState, StateSourceCoverage,
    measurement::CounterUnit,
    resources::{
        ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind, ConnectionOutcomeObservation,
        ConnectionOutcomeProfile, ConnectionOutcomeRate, native_connection_rate,
    },
    time::canonical_time,
};
use std::collections::{BTreeMap, BTreeSet};
pub const MAX_CONNECTION_OUTCOME_ROWS: usize = CollectionBudget::upper_limits().max_snapshot_rows as usize;
pub struct ConnectionOutcomeRead<'a> {
    pub target: &'a CollectionTarget,
    pub context: &'a ObservationReadContext,
    pub sources: &'a [StateSourceCoverage],
    pub observations: &'a [ConnectionOutcomeObservation],
}
/// A validated population. A limit bounds retained detail only. Totals and rates cover every original row.
pub struct ConnectionOutcomePopulation<'a> {
    pub rows: Vec<(&'a ConnectionOutcomeObservation, ConnectionOutcomeProfile)>,
    pub mapped_rows: usize,
    pub has_unsupported: bool,
    pub rates: BTreeMap<ConnectionOutcomeMetricKind, ConnectionOutcomeRate>,
}

impl<'a> ConnectionOutcomeRead<'a> {
    pub fn is_valid(
        &self,
        read_complete: bool,
        profile_for: impl Fn(&ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile>,
    ) -> bool {
        self.validate(read_complete, profile_for, |_, _| {})
    }

    /// Keep observations private until every original row and source count has been checked.
    fn validate(
        &self,
        read_complete: bool,
        profile_for: impl Fn(&ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile>,
        mut observe: impl FnMut(&'a ConnectionOutcomeObservation, ConnectionOutcomeProfile),
    ) -> bool {
        if !self.target.is_valid()
            || !self.context.is_valid()
            || self.context.native().is_some_and(|context| &context.target != self.target)
            || self.sources.is_empty()
            || self.sources.len() > 128
            || self.observations.len() > MAX_CONNECTION_OUTCOME_ROWS
        {
            return false;
        }
        let mut sources = BTreeMap::new();
        let mut declared = 0u64;
        for source in self.sources {
            if !source.is_valid()
                || sources.insert(source.source.as_str(), (source, 0usize)).is_some()
                || self.context.native().is_some_and(|context| !context.partition.is_qualified())
                    && source.complete_scope
            {
                return false;
            }
            declared += u64::from(source.records);
        }
        if declared > MAX_CONNECTION_OUTCOME_ROWS as u64 {
            return false;
        }
        let mut keys = BTreeSet::new();
        for row in self.observations {
            let Some((source, count)) = sources.get_mut(row.source.as_str()) else { return false };
            if !row.counters.is_valid()
                || !matches!(source.state, SourceState::Collected | SourceState::Partial)
                || !keys.insert((&row.source, row.key().ok()))
            {
                return false;
            }
            if let Some(profile) = profile_for(row) {
                if profile.scope != row.counters.scope
                    || (profile.scope == MeasurementScope::Database
                        && self.target.database().is_none_or(|database| {
                            row.counters.properties.get("datname").is_some_and(|name| name != &database.database)
                        }))
                    || profile.metrics.is_empty()
                    || profile.metrics.len() > 32
                    || profile.observed_at.as_deref().is_some_and(|at| {
                        at.len() > 64
                            || canonical_time(at).is_err()
                            || self.context.native().is_some_and(|context| {
                                !ObservationBounds::new(&context.observed_from, &context.observed_until)
                                    .is_some_and(|bounds| bounds.contains(at))
                            })
                    })
                    || profile.metrics.iter().enumerate().any(|(index, metric)| {
                        row.counters.counters.iter().any(|counter| {
                            counter.key == metric.native_key
                                && (counter.unit != metric.kind.unit()
                                    || counter.nature != metric.kind.nature()
                                    || (metric.kind.unit() == CounterUnit::Count && counter.value.integer().is_none())
                                    || metric.availability == ConnectionOutcomeAvailability::Unsupported)
                        }) || profile.metrics[..index]
                            .iter()
                            .any(|prior| prior.kind == metric.kind || prior.native_key == metric.native_key)
                    })
                {
                    return false;
                }
                observe(row, profile);
            }
            *count += 1;
        }
        sources.values().all(|(source, count)| {
            *count <= source.records as usize && (!read_complete || *count == source.records as usize)
        })
    }

    pub fn rates(
        &self,
        profile_for: impl Fn(&ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile>,
    ) -> BTreeMap<ConnectionOutcomeMetricKind, ConnectionOutcomeRate> {
        self.population(false, profile_for, 0).map(|population| population.rates).unwrap_or_default()
    }

    pub fn population(
        &self,
        read_complete: bool,
        profile_for: impl Fn(&ConnectionOutcomeObservation) -> Option<ConnectionOutcomeProfile>,
        detail_limit: usize,
    ) -> Option<ConnectionOutcomePopulation<'a>> {
        let mut rows = Vec::new();
        let mut mapped_rows = 0;
        let mut has_unsupported = false;
        let mut rates = BTreeMap::new();
        if !self.validate(read_complete, profile_for, |row, profile| {
            mapped_rows += 1;
            for metric in &profile.metrics {
                has_unsupported |= metric.availability == ConnectionOutcomeAvailability::Unsupported;
                // A metric shared by two populations cannot be attributed to either one.
                rates
                    .entry(metric.kind)
                    .and_modify(|rate| *rate = None)
                    .or_insert_with(|| native_connection_rate(&profile, &row.counters, metric));
            }
            if rows.len() < detail_limit {
                rows.push((row, profile));
            }
        }) {
            return None;
        }
        let rates = rates.into_iter().filter_map(|(kind, rate)| rate.map(|rate| (kind, rate))).collect();
        Some(ConnectionOutcomePopulation { rows, mapped_rows, has_unsupported, rates })
    }
}
