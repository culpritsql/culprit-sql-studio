//! ClickHouse native facts (`ClickhouseFact`).

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, Snapshot};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of ClickHouse facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum ClickhouseFact {
    Observation(Box<ClickHouseObservation>),
    ClickHouseInvestigationScope { focus: Box<ClickHouseInvestigation> },
}

impl ClickhouseFact {
    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::Observation(point) => point.is_valid(),
            Self::ClickHouseInvestigationScope { .. } => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Observation(point) => point.identity().key().is_ok_and(|expected| expected == key),
            Self::ClickHouseInvestigationScope { .. } => false,
        }
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Observation(point) => source == point.source_name(),
            Self::ClickHouseInvestigationScope { .. } => false,
        }
    }

    pub(crate) fn redact_sample(&mut self) {
        if let Self::Observation(point) = self
            && let ClickHouseObservation::QueryFamily(row) = point.as_mut()
        {
            row.redact_statement();
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::Observation(point) => match point.as_ref() {
                ClickHouseObservation::QueryFamily(row) => vec![DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: format!("{prefix}/observation/sample").into(),
                    payload: &row.sample,
                }],
                _ => Vec::new(),
            },
            Self::ClickHouseInvestigationScope { .. } => Vec::new(),
        }
    }
}

pub fn observations(snapshot: &Snapshot) -> impl Iterator<Item = &ClickHouseObservation> {
    snapshot.observations.iter().filter_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) => Some(point.as_ref()),
        _ => None,
    })
}

pub fn observations_mut(snapshot: &mut Snapshot) -> impl Iterator<Item = &mut ClickHouseObservation> {
    snapshot.observations.iter_mut().filter_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(point))) => Some(point.as_mut()),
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
            ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(Box::new(point)))),
        ));
    }
}
