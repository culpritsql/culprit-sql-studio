//! Original replication counter endpoints. Capture adjacency is established by the history owner.
use std::collections::BTreeMap;

use culprit_model::{DatabaseIdentity, ObservationBounds, Result, SourceState, native_counters::NativeCounterSet};
use culprit_protocol::{
    CollectionStop, DiagnosticEvidenceRef, NativeRecordIdentity, ObservedSample, StateSnapshotDescription,
};

use super::{PostgresErrorInterval, PostgresErrorReading, PostgresReplicationError};

pub struct PostgresErrorRow<'a> {
    pub sample: ObservedSample<'a>,
    pub counters: &'a NativeCounterSet,
    pub reference: &'a DiagnosticEvidenceRef,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CounterOwner {
    row_key: String,
    member: String,
    subject: String,
    /// The first reset gives the counter another owner, so nothing is compared across it. After the crash of one process, the
    /// server counts from zero again and says nothing about it. If just as many errors came since then, or more, the increase
    /// is too small, but each error in it is a new one.
    reset_at: Option<String>,
    error: PostgresReplicationError,
}

impl CounterOwner {
    fn for_interval(interval: &PostgresErrorInterval) -> Option<Self> {
        let NativeRecordIdentity::Operational { key, source } = &interval.after.reference.native_key else {
            return None;
        };
        (source == interval.error.native_source()).then(|| Self {
            row_key: key.clone(),
            error: interval.error,
            member: interval.member.clone(),
            subject: interval.subject.clone(),
            reset_at: interval.reset_at.clone(),
        })
    }

    fn reading<D>(
        database: &DatabaseIdentity,
        header: &StateSnapshotDescription<D>,
        row: &PostgresErrorRow<'_>,
        error: PostgresReplicationError,
    ) -> Option<(Self, PostgresErrorReading)> {
        let native = error.native_source();
        let NativeRecordIdentity::Operational { source, key } = &row.reference.native_key else { return None };
        if database.engine != crate::ID
            || source != native
            || !row.sample.is_plain_at(row.counters.scope)
            || row.sample.source.as_str() != native
            || row.sample.key != key
            || row.sample.key != row.counters.key().ok()?
            || !header.sources.iter().any(|coverage| {
                coverage.source == native
                    && coverage.complete_scope
                    && coverage.state == SourceState::Collected
                    && coverage.stopped.is_none()
                    && coverage.error_code.is_none()
            })
        {
            return None;
        }
        let bounds = ObservationBounds::new(&header.observed_from, &header.observed_until)?;
        let sample = error.sample(row.counters, database, &bounds)?;
        let owner = Self {
            row_key: key.clone(),
            member: sample.member.to_owned(),
            subject: sample.subject.to_owned(),
            reset_at: sample.reset_at.map(str::to_owned),
            error,
        };
        let reading = PostgresErrorReading {
            reference: row.reference.clone(),
            observed_at: sample.at.to_owned(),
            value: sample.value,
            subscription_conflicts: sample.subscription_conflicts,
        };
        Some((owner, reading))
    }
}

#[derive(Clone, Debug, Default)]
pub struct PostgresErrorReadings {
    readings: BTreeMap<CounterOwner, PostgresErrorReading>,
}

impl PostgresErrorReadings {
    pub const HISTORY_NAMESPACE: &'static str = "postgres-error-history-v1";
    /// A replication error interval compares two adjacent readings.
    pub const HISTORY_DEPTH: u32 = 1;

    pub fn from_samples<'a, D>(
        database: &DatabaseIdentity,
        header: &StateSnapshotDescription<D>,
        rows: impl IntoIterator<Item = PostgresErrorRow<'a>>,
    ) -> Result<Self> {
        let mut readings = BTreeMap::new();
        for row in rows {
            for error in PostgresReplicationError::counters() {
                if let Some((owner, reading)) = CounterOwner::reading(database, header, &row, error)
                    && readings.insert(owner, reading).is_some()
                {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
        }
        Ok(Self { readings })
    }

    pub fn changes_since(&self, before: &Self) -> Vec<PostgresErrorInterval> {
        self.readings
            .iter()
            .filter_map(|(owner, after)| {
                let interval = PostgresErrorInterval {
                    error: owner.error,
                    member: owner.member.clone(),
                    subject: owner.subject.clone(),
                    reset_at: owner.reset_at.clone(),
                    before: before.readings.get(owner)?.clone(),
                    after: after.clone(),
                };
                interval.increase().map(|_| interval)
            })
            .collect()
    }

    pub fn matches_endpoints(&self, before: &Self, interval: &PostgresErrorInterval) -> bool {
        let Some(owner) = CounterOwner::for_interval(interval) else { return false };
        interval.increase().is_some()
            && self.readings.get(&owner) == Some(&interval.after)
            && before.readings.get(&owner) == Some(&interval.before)
    }

    pub fn contains_after(&self, interval: &PostgresErrorInterval) -> bool {
        CounterOwner::for_interval(interval).and_then(|key| self.readings.get(&key)) == Some(&interval.after)
    }
}

impl PostgresErrorInterval {
    pub fn matches_sample<D>(
        &self,
        database: &DatabaseIdentity,
        header: &StateSnapshotDescription<D>,
        row: &PostgresErrorRow<'_>,
    ) -> bool {
        let Some(owner) = CounterOwner::for_interval(self) else { return false };
        CounterOwner::reading(database, header, row, self.error)
            .is_some_and(|(key, reading)| key == owner && reading == self.after)
    }
}
