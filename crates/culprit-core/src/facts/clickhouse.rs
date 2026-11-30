//! ClickHouse native facts (`ClickhouseFact`, `ClickHouseOperationalFact`, `ClickHouseSourceObservation`).

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, Snapshot};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// ClickHouse records carried on [`crate::Snapshot::observations`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ClickhouseFact {
    Observation(ClickHouseObservation),
}

pub fn observations(snapshot: &Snapshot) -> impl Iterator<Item = &ClickHouseObservation> {
    snapshot.observations.iter().filter_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) => Some(point),
        _ => None,
    })
}

pub fn observations_mut(snapshot: &mut Snapshot) -> impl Iterator<Item = &mut ClickHouseObservation> {
    snapshot.observations.iter_mut().filter_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) => Some(point),
        _ => None,
    })
}

pub fn set_observations(snapshot: &mut Snapshot, points: Vec<ClickHouseObservation>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(_))))
    });
    for point in points {
        snapshot.observations.push(Observation::server(
            "clickhouse",
            ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))),
        ));
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ClickHouseOperationalFact {
    ClickHouse(Box<ClickHouseObservation>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ClickHouseSourceObservation {
    ClickHouseInvestigation { snapshot: StateSnapshotDescription, focus: Box<ClickHouseInvestigation> },
}
