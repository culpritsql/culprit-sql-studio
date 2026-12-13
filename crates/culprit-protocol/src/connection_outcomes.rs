//! Validate and rate an original source population with the caller's admitted connection-counter profile.
use crate::{CollectionBudget, CollectionTarget, ObservationReadContext, captured_snapshot::population};
use culprit_model::{
    MeasurementScope, ObservationBounds, StateSourceCoverage,
    measurement::CounterUnit,
    resources::{
        ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind, ConnectionOutcomeObservation,
        ConnectionOutcomeProfile, ConnectionOutcomeRate, native_connection_rate,
    },
    time::canonical_time,
};
use std::collections::BTreeMap;
pub const MAX_CONNECTION_OUTCOME_ROWS: usize = CollectionBudget::upper_limits().max_snapshot_rows as usize;
const MAX_PROFILE_METRICS: usize = 32;
const MAX_NATIVE_TIME_BYTES: usize = 64;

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
            || self.observations.len() > MAX_CONNECTION_OUTCOME_ROWS
        {
            return false;
        }
        // A later duplicate, missing or foreign observation invalidates the
        // entire population before the first engine-specific interpretation.
        let keys = self.observations.iter().map(|row| {
            if !row.counters.is_valid() {
                return Err(crate::CollectionStop::InvalidPage.error());
            }
            Ok((row.source.as_str(), row.key()?))
        });
        if population::validate(self.sources, read_complete, keys, None).is_err() {
            return false;
        }
        if self.context.native().is_some_and(|context| !context.partition.is_qualified())
            && self.sources.iter().any(|source| source.complete_scope)
        {
            return false;
        }
        for row in self.observations {
            if let Some(profile) = profile_for(row) {
                if !self.accepts_profile(row, &profile) {
                    return false;
                }
                observe(row, profile);
            }
        }
        true
    }

    fn accepts_profile(&self, row: &ConnectionOutcomeObservation, profile: &ConnectionOutcomeProfile) -> bool {
        if profile.scope != row.counters.scope
            || profile.metrics.is_empty()
            || profile.metrics.len() > MAX_PROFILE_METRICS
        {
            return false;
        }
        if profile.scope == MeasurementScope::Database {
            let Some(database) = self.target.database() else { return false };
            if let Some(key) = profile.properties.database
                && row.counters.properties.get(key).is_some_and(|name| name != &database.database)
            {
                return false;
            }
        }
        if let Some(at) = profile.observed_at(&row.counters)
            && (at.len() > MAX_NATIVE_TIME_BYTES
                || canonical_time(at).is_err()
                || self.context.native().is_some_and(|context| {
                    !ObservationBounds::new(&context.observed_from, &context.observed_until)
                        .is_some_and(|bounds| bounds.contains(at))
                }))
        {
            return false;
        }
        profile.metrics.iter().enumerate().all(|(index, metric)| {
            !profile.metrics[..index]
                .iter()
                .any(|prior| prior.kind == metric.kind || prior.native_key == metric.native_key)
                && row.counters.counters.iter().filter(|counter| counter.key == metric.native_key).all(|counter| {
                    counter.unit == metric.kind.unit()
                        && counter.nature == metric.kind.nature()
                        && (metric.kind.unit() != CounterUnit::Count || counter.value.integer().is_some())
                        && metric.availability != ConnectionOutcomeAvailability::Unsupported
                })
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
