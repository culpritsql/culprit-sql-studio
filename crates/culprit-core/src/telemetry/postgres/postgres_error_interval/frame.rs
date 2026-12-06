use super::{
    BTreeMap, PostgresErrorInterval, PostgresErrorReading, PostgresReplicationError, PostgresSubscriptionConflict,
    postgres_error_history_source, postgres_error_predecessor,
};
use crate::Result;
use crate::telemetry::{
    CollectionDescription, CounterNature, CounterUnit, DiagnosticOriginalRow, MeasurementValue, NativeCounterSet,
    StateSnapshotDescription, TelemetryRecord, exact_counter, positive_id,
};
use culprit_model::{ObservationBounds, valid_digest};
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
            || set.identity.id != native
            || set.scope != crate::MeasurementScope::Database
            || observation.key != set.key().ok()?
            || !positive_id(set.identity.qualifiers.get("dbid")?)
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
        let (at, member) = qualified_sample_clock(header, set)?;
        let subject = subject(error, set, database)?;
        let (reset_at, value) = native_count(set, error.native_counter())?;
        let subscription_conflicts = if error == PostgresReplicationError::Apply {
            PostgresSubscriptionConflict::ALL
                .iter()
                .filter_map(|&kind| {
                    let (reset, count) = native_count(set, kind.native_name())?;
                    (reset == reset_at).then(|| (kind, count.to_owned()))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        let owner = Self {
            row_key: observation.key.clone(),
            member: member.to_owned(),
            subject: subject.to_owned(),
            reset_at: reset_at.to_owned(),
            error,
        };
        Some((
            owner,
            PostgresErrorReading {
                reference: row.reference.clone(),
                observed_at: at.to_owned(),
                value: value.to_owned(),
                subscription_conflicts,
            },
        ))
    }
}

fn qualified_sample_clock<'a>(
    header: &StateSnapshotDescription,
    set: &'a NativeCounterSet,
) -> Option<(&'a str, &'a str)> {
    let at = set.properties.get("counter_observed_at")?;
    let boot = set.identity.qualifiers.get("postmaster_started_at")?;
    let member = set.properties.get("counter_member")?;
    (ObservationBounds::new(&header.observed_from, &header.observed_until)?.contains(at)
        && ObservationBounds::new(boot, at).is_some()
        && valid_digest(member))
    .then_some((at, member))
}

fn subject<'a>(
    error: PostgresReplicationError,
    set: &'a NativeCounterSet,
    database: &'a crate::DatabaseIdentity,
) -> Option<&'a str> {
    let role = set.properties.get("in_recovery")?.as_str();
    match error {
        PostgresReplicationError::Recovery { .. }
            if role == "true" && set.properties.get("datname")? == &database.database =>
        {
            Some(&database.database)
        }
        PostgresReplicationError::Apply | PostgresReplicationError::InitialSync
            if role == "false" && positive_id(set.identity.qualifiers.get("subid")?) =>
        {
            set.properties.get("subname").map(String::as_str)
        }
        _ => None,
    }
}

fn native_count<'a>(set: &'a NativeCounterSet, name: &str) -> Option<(&'a str, &'a str)> {
    let sample = set.counters.iter().find(|sample| {
        sample.key == name
            && sample.native_name == name
            && sample.native_object == set.identity.id
            && sample.native_instance.is_none()
            && sample.native_type.is_none()
            && sample.scope == set.scope
            && sample.unit == CounterUnit::Count
            && sample.nature == CounterNature::Cumulative
    })?;
    match (&sample.reset, &sample.value) {
        (crate::ResetMarker::At(reset), MeasurementValue::Integer(value)) if exact_counter(value) => {
            Some((reset, value))
        }
        _ => None,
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
