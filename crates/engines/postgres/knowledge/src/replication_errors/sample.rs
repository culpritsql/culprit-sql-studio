//! A PostgreSQL counter reading belongs to one native member, database or subscription, and reset.
use super::{PostgresReplicationError, PostgresSubscriptionConflict};
use culprit_model::native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSet};
use culprit_model::{Counter, DatabaseIdentity, MeasurementScope, ObservationBounds, ResetMarker, valid_digest};
use std::collections::BTreeMap;

pub struct ReplicationErrorSample<'a> {
    pub member: &'a str,
    pub subject: &'a str,
    pub at: &'a str,
    /// `None` if nobody ever reset the counter. The server has no time for it then, and most have never been reset.
    pub reset_at: Option<&'a str>,
    pub value: Counter,
    pub subscription_conflicts: BTreeMap<PostgresSubscriptionConflict, Counter>,
}

impl PostgresReplicationError {
    pub fn sample<'a>(
        self,
        set: &'a NativeCounterSet,
        database: &'a DatabaseIdentity,
        bounds: &ObservationBounds,
    ) -> Option<ReplicationErrorSample<'a>> {
        if set.identity.id != self.native_source()
            || set.scope != MeasurementScope::Database
            || !positive_id(set.identity.qualifiers.get("dbid")?)
        {
            return None;
        }
        let (at, member) = qualified_sample_clock(bounds, set)?;
        let subject = subject(self, set, database)?;
        let (reset_at, value) = native_count(set, self.native_counter())?;
        let subscription_conflicts = if self == Self::Apply {
            PostgresSubscriptionConflict::ALL
                .iter()
                .filter_map(|&kind| {
                    let (reset, count) = native_count(set, kind.native_name())?;
                    (reset == reset_at).then_some((kind, count))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        Some(ReplicationErrorSample { member, subject, at, reset_at, value, subscription_conflicts })
    }
}

fn positive_id(value: &str) -> bool {
    Counter::parse(value).is_ok_and(|id| id.get() > 0)
}

fn qualified_sample_clock<'a>(bounds: &ObservationBounds, set: &'a NativeCounterSet) -> Option<(&'a str, &'a str)> {
    let at = set.properties.get("counter_observed_at")?;
    let boot = set.identity.qualifiers.get("postmaster_started_at")?;
    let member = set.properties.get("counter_member")?;
    (bounds.contains(at) && ObservationBounds::new(boot, at).is_some() && valid_digest(member)).then_some((at, member))
}

fn subject<'a>(
    error: PostgresReplicationError,
    set: &'a NativeCounterSet,
    database: &'a DatabaseIdentity,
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

fn native_count<'a>(set: &'a NativeCounterSet, name: &str) -> Option<(Option<&'a str>, Counter)> {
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
    let MeasurementValue::Integer(value) = &sample.value else { return None };
    let reset = match &sample.reset {
        ResetMarker::At(reset) => Some(reset.as_str()),
        ResetMarker::Unknown => None,
        ResetMarker::Generation(_) => return None,
    };
    Some((reset, *value))
}
