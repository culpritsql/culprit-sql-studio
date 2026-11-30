//! MySQL and MariaDB native facts (`MysqlFact`).

use crate::facts::EngineFact;
use crate::operations::ClusterHealth;
use crate::telemetry::*;
use crate::{MeasurementScope, Observation, ObservationBody, Result, Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of MySQL and MariaDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MysqlFact {
    ClusterHealth(ClusterHealth),
    GroupReplication(RecordedOperationalRead),
    Galera(RecordedOperationalRead),
    ScheduledEvents { snapshot: Box<MysqlEventsSnapshot>, read_complete: bool },
    ErrorLog(Box<MysqlErrorLogSnapshot>),
    MysqlErrorLog(Box<MysqlErrorLogObservation>),
    MysqlScheduledEvent(Box<MysqlScheduledEvent>),
    MysqlGroupReplication(Box<MysqlGroupReplicationPoint>),
    MariadbGalera(Box<MariadbGaleraPoint>),
    MysqlEventsScope { metadata: Box<MysqlEventsMetadata> },
    GroupReplicationScope { metadata: Box<MysqlGroupReplicationMetadata> },
    GaleraScope { metadata: Box<MariadbGaleraMetadata> },
}

impl MysqlFact {
    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::MysqlErrorLog(obs) => obs.is_valid(),
            Self::MysqlScheduledEvent(point) => point.is_valid(),
            Self::MysqlGroupReplication(point) => point.is_valid(),
            Self::MariadbGalera(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::MysqlErrorLog(obs) => obs.key(),
            Self::MysqlScheduledEvent(point) => point.key(),
            Self::MysqlGroupReplication(point) => point.key(),
            Self::MariadbGalera(point) => point.key(),
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::MysqlErrorLog(_) => true,
            Self::MysqlScheduledEvent(_) => source == MYSQL_SCHEDULED_EVENTS_SOURCE,
            Self::MysqlGroupReplication(point) => source == point.source(),
            Self::MariadbGalera(point) => source == point.source(),
            _ => false,
        }
    }

    pub(crate) fn redact_sample(&mut self) {
        if let Self::MysqlErrorLog(obs) = self {
            obs.redact();
        }
    }
}

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&MysqlFact) -> bool,
    fact: Option<MysqlFact>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(source, scope, ObservationBody::Engine(EngineFact::Mysql(fact))));
    }
}

pub fn cluster_health(snapshot: &Snapshot) -> Option<&ClusterHealth> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(c))) => Some(c),
        _ => None,
    })
}

pub fn cluster_health_mut(snapshot: &mut Snapshot) -> Option<&mut ClusterHealth> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(c))) => Some(c),
        _ => None,
    })
}

pub fn set_cluster_health(snapshot: &mut Snapshot, value: Option<ClusterHealth>) {
    set_singleton(
        snapshot,
        source_id::CLUSTER_HEALTH,
        MeasurementScope::Server,
        |f| matches!(f, MysqlFact::ClusterHealth(_)),
        value.map(MysqlFact::ClusterHealth),
    );
}

pub fn group_replication(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    snapshot
        .observations
        .iter()
        .filter_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::GroupReplication(v))) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn set_group_replication(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(MysqlFact::GroupReplication(_)))));
    for read in list {
        snapshot.observations.push(Observation::server(
            MYSQL_GROUP_REPLICATION_SOURCE,
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::GroupReplication(read))),
        ));
    }
}

pub fn append_group_replication(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = group_replication(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_group_replication(snapshot, list);
    Ok(())
}

pub fn galera(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    snapshot
        .observations
        .iter()
        .filter_map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::Galera(v))) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn set_galera(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(MysqlFact::Galera(_)))));
    for read in list {
        snapshot.observations.push(Observation::server(
            source_id::CLUSTER_HEALTH,
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::Galera(read))),
        ));
    }
}

pub fn append_galera(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = galera(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_galera(snapshot, list);
    Ok(())
}

pub fn scheduled_events(snapshot: &Snapshot) -> Option<(&MysqlEventsSnapshot, bool)> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete })) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    })
}

pub fn set_scheduled_events(snapshot: &mut Snapshot, value: Option<(Box<MysqlEventsSnapshot>, bool)>) {
    set_singleton(
        snapshot,
        MYSQL_SCHEDULED_EVENTS_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, MysqlFact::ScheduledEvents { .. }),
        value.map(|(snapshot, read_complete)| MysqlFact::ScheduledEvents { snapshot, read_complete }),
    );
}

pub fn take_scheduled_events(snapshot: &mut Snapshot) -> Option<(Box<MysqlEventsSnapshot>, bool)> {
    let idx = snapshot.observations.iter().position(|obs| {
        matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ScheduledEvents { .. })))
    })?;
    match snapshot.observations.remove(idx).body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete })) => {
            Some((snapshot, read_complete))
        }
        _ => None,
    }
}

pub fn error_log(snapshot: &Snapshot) -> Option<&MysqlErrorLogSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ErrorLog(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn error_log_mut(snapshot: &mut Snapshot) -> Option<&mut MysqlErrorLogSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ErrorLog(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_error_log(snapshot: &mut Snapshot, value: Option<MysqlErrorLogSnapshot>) {
    let source = value.as_ref().map_or(source_id::NATIVE_FAILURES, |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Server,
        |f| matches!(f, MysqlFact::ErrorLog(_)),
        value.map(|v| MysqlFact::ErrorLog(Box::new(v))),
    );
}
