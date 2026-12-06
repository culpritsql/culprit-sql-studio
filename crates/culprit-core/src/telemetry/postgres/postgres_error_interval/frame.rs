use super::{
    PostgresErrorInterval, PostgresErrorReading, PostgresReplicationError, postgres_error_history_source,
    postgres_error_predecessor,
};
use crate::Result;
use crate::telemetry::{CollectionDescription, DiagnosticOriginalRow, TelemetryRecord};
use culprit_model::ObservationBounds;
use culprit_protocol::{CollectionStop, NativeRecordIdentity};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CounterOwner {
    row_key: String,
    member: String,
    subject: String,
    reset_at: String,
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
    fn matches_interval(&self, interval: &PostgresErrorInterval) -> bool {
        self.error == interval.error
            && self.member == interval.member
            && self.reset_at == interval.reset_at
            && self.subject == interval.subject
    }

    fn reading(
        source: &CollectionDescription,
        row: &DiagnosticOriginalRow<'_>,
        error: PostgresReplicationError,
    ) -> Option<(Self, PostgresErrorReading)> {
        let TelemetryRecord::Operational(observation) = row.record else { return None };
        let crate::ObservationBody::CounterSet(set) = &observation.body else { return None };
        let header = source.observation.snapshot()?;
        let native = error.native_source();
        let database = source.target.database()?;
        if observation.source != native
            || observation.key != set.key().ok()?
            || !header.sources.iter().any(|coverage| {
                coverage.source == native
                    && coverage.complete_scope
                    && coverage.state == crate::SourceState::Collected
                    && coverage.stopped.is_none()
                    && coverage.error_code.is_none()
            })
        {
            return None;
        }
        let bounds = ObservationBounds::new(&header.observed_from, &header.observed_until)?;
        let sample = error.sample(set, database, &bounds)?;
        let owner = Self {
            row_key: observation.key.clone(),
            member: sample.member.to_owned(),
            subject: sample.subject.to_owned(),
            reset_at: sample.reset_at.to_owned(),
            error,
        };
        Some((
            owner,
            PostgresErrorReading {
                reference: row.reference.clone(),
                observed_at: sample.at.to_owned(),
                value: sample.value.to_owned(),
                subscription_conflicts: sample.subscription_conflicts,
            },
        ))
    }
}

#[derive(Clone, Debug)]
pub struct PostgresErrorFrame {
    source: CollectionDescription,
    readings: std::collections::BTreeMap<CounterOwner, PostgresErrorReading>,
}

impl PostgresErrorFrame {
    pub(crate) fn from_verified(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        if !postgres_error_history_source(source) {
            return Ok(None);
        }
        let mut readings = std::collections::BTreeMap::new();
        for row in rows {
            for error in PostgresReplicationError::counters() {
                if let Some((owner, reading)) = CounterOwner::reading(source, row, error)
                    && readings.insert(owner, reading).is_some()
                {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
        }
        Ok(Some(Self { source: source.clone(), readings }))
    }

    pub fn changes_since(&self, before: &Self) -> Result<Vec<PostgresErrorInterval>> {
        if postgres_error_predecessor(&self.source, [(0, &before.source)])? != Some(0) {
            return Ok(Vec::new());
        }
        Ok(self
            .readings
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
            .collect())
    }

    pub fn authenticates(&self, before: &Self, interval: &PostgresErrorInterval) -> Result<bool> {
        let Some(owner) = CounterOwner::for_interval(interval) else { return Ok(false) };
        Ok(interval.increase().is_some()
            && postgres_error_predecessor(&self.source, [(0, &before.source)])? == Some(0)
            && self.readings.get(&owner) == Some(&interval.after)
            && before.readings.get(&owner) == Some(&interval.before))
    }

    pub(in crate::telemetry) fn contains_after(&self, interval: &PostgresErrorInterval) -> bool {
        CounterOwner::for_interval(interval).and_then(|key| self.readings.get(&key)) == Some(&interval.after)
    }
}

impl PostgresErrorInterval {
    pub(in crate::telemetry) fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        let row = DiagnosticOriginalRow { reference: &self.after.reference, record };
        postgres_error_history_source(source)
            && CounterOwner::reading(source, &row, self.error)
                .is_some_and(|(owner, reading)| owner.matches_interval(self) && reading == self.after)
    }
}
