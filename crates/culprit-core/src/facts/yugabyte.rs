//! YugabyteDB native facts (`YugabyteFact`).

use crate::facts::EngineFact;
use crate::operations::{NodeResources, TerminationHistory};
use crate::telemetry::*;
use crate::waits::ActivityHistory;
use crate::{MeasurementScope, Observation, ObservationBody, Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of YugabyteDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum YugabyteFact {
    #[serde(rename = "ysql-termination")]
    Termination(Box<YsqlTerminationObservation>),
    ActivityHistory(Box<ActivityHistory>),
    TerminationHistory(Box<TerminationHistory>),
    NodeResources(Box<NodeResources>),
    MaintenanceProgressRead(Box<MaintenanceProgressSnapshot>),
}

impl YugabyteFact {
    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::Termination(point) => point.is_valid(),
            Self::ActivityHistory(_)
            | Self::TerminationHistory(_)
            | Self::NodeResources(_)
            | Self::MaintenanceProgressRead(_) => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Termination(point) => point.key().is_ok_and(|expected| expected == key),
            _ => false,
        }
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Termination(_) => source == YB_TERMINATED_QUERIES_SOURCE,
            _ => false,
        }
    }
}

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&YugabyteFact) -> bool,
    fact: Option<YugabyteFact>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Yugabyte(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(
            source,
            scope,
            ObservationBody::Engine(EngineFact::Yugabyte(fact)),
        ));
    }
}

pub fn activity_history(snapshot: &Snapshot) -> Option<&ActivityHistory> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn activity_history_mut(snapshot: &mut Snapshot) -> Option<&mut ActivityHistory> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::ActivityHistory(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_activity_history(snapshot: &mut Snapshot, value: Option<ActivityHistory>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_ACTIVITY_HISTORY,
        MeasurementScope::Database,
        |f| matches!(f, YugabyteFact::ActivityHistory(_)),
        value.map(|v| YugabyteFact::ActivityHistory(Box::new(v))),
    );
}

pub fn termination_history(snapshot: &Snapshot) -> Option<&TerminationHistory> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn termination_history_mut(snapshot: &mut Snapshot) -> Option<&mut TerminationHistory> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::TerminationHistory(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_termination_history(snapshot: &mut Snapshot, value: Option<TerminationHistory>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_TERMINATIONS,
        MeasurementScope::Server,
        |f| matches!(f, YugabyteFact::TerminationHistory(_)),
        value.map(|v| YugabyteFact::TerminationHistory(Box::new(v))),
    );
}

pub fn node_resources(snapshot: &Snapshot) -> Option<&NodeResources> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn node_resources_mut(snapshot: &mut Snapshot) -> Option<&mut NodeResources> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::NodeResources(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_node_resources(snapshot: &mut Snapshot, value: Option<NodeResources>) {
    set_singleton(
        snapshot,
        source_id::DOCDB_NODE_RESOURCES,
        MeasurementScope::Server,
        |f| matches!(f, YugabyteFact::NodeResources(_)),
        value.map(|v| YugabyteFact::NodeResources(Box::new(v))),
    );
}

pub fn maintenance_progress_read(snapshot: &Snapshot) -> Option<&MaintenanceProgressSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn maintenance_progress_read_mut(snapshot: &mut Snapshot) -> Option<&mut MaintenanceProgressSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgressRead(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_maintenance_progress_read(snapshot: &mut Snapshot, value: Option<MaintenanceProgressSnapshot>) {
    let source = value.as_ref().map_or("maintenance_progress", |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Database,
        |f| matches!(f, YugabyteFact::MaintenanceProgressRead(_)),
        value.map(|v| YugabyteFact::MaintenanceProgressRead(Box::new(v))),
    );
}
