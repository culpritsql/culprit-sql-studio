//! MySQL and MariaDB native facts (`MysqlFact`, `MysqlOperationalFact`, `MysqlSourceObservation`).

use crate::facts::EngineFact;
use crate::operations::ClusterHealth;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, Result, Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// MySQL and MariaDB records carried on [`crate::Snapshot::observations`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MysqlFact {
    ClusterHealth(ClusterHealth),
    GroupReplication(RecordedOperationalRead),
    Galera(RecordedOperationalRead),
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
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(_)))));
    if let Some(value) = value {
        snapshot.observations.push(Observation::server(
            source_id::CLUSTER_HEALTH,
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(value))),
        ));
    }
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MysqlOperationalFact {
    MysqlErrorLog(Box<MysqlErrorLogObservation>),
    MysqlScheduledEvent(Box<MysqlScheduledEvent>),
    MysqlGroupReplication(Box<MysqlGroupReplicationPoint>),
    MariadbGalera(Box<MariadbGaleraPoint>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MysqlSourceObservation {
    MysqlEvents { snapshot: StateSnapshotDescription, metadata: Box<MysqlEventsMetadata> },
    GroupReplication { snapshot: StateSnapshotDescription, metadata: Box<MysqlGroupReplicationMetadata> },
    Galera { snapshot: StateSnapshotDescription, metadata: Box<MariadbGaleraMetadata> },
}
