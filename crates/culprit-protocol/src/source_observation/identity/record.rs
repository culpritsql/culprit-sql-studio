//! One projection supplies both the native receipt key and the scoped record digest.
//! A definition version, statement resolution and an attempt revision affect only the digest.
use super::SourceIdentity;
use crate::{NativeRecordIdentity, TelemetryRange};
use culprit_model::{
    ActivityKey, CaptureIdentity, OriginalDigest, Result, runtime_measurement::NativeMeasurementKey,
    time::canonical_time,
};
use serde::Serialize;

/// The native row stays with its owner. Only identity fields cross the capture boundary.
pub enum RecordKey<'a> {
    Runtime(&'a NativeMeasurementKey),
    Waits { key: &'a NativeMeasurementKey, category: &'a str },
    QueryDefinition(&'a str),
    PlanDefinition(&'a str),
    ResourceSample { at: &'a str, replica_id: Option<&'a str> },
    Activity(&'a ActivityKey),
    DiagnosticCheckpoint(&'a str),
    Deadlock { position: &'a str, ordinal: u32 },
    Operational { source: &'a crate::ObservedSourceId, key: &'a str },
    WaitCounter { source: &'a str, wait_type: &'a str },
    Replication { source: &'a str, key: String },
    Setting { source: &'a str, namespace: &'a str, name: &'a str },
    Tuning { source: &'a str, key: String },
    ObjectDefinition { source: &'a str, key: &'a str, version: &'a str },
    CollectorConnection(&'a CaptureIdentity),
    DerivedIncident { analysis_id: &'a str, key: String },
    DerivedFinding { analysis_id: &'a str, key: String },
    DerivedChange { analysis_id: &'a str, key: String },
}

impl From<RecordKey<'_>> for NativeRecordIdentity {
    fn from(key: RecordKey<'_>) -> Self {
        match key {
            RecordKey::Runtime(key) => Self::Runtime(key.native.clone()),
            RecordKey::Waits { key, category } => Self::Waits { key: key.native.clone(), category: category.into() },
            RecordKey::QueryDefinition(id) => Self::QueryDefinition(id.into()),
            RecordKey::PlanDefinition(id) => Self::PlanDefinition(id.into()),
            RecordKey::ResourceSample { at, replica_id } => {
                Self::ResourceSample { at: at.into(), replica_id: replica_id.map(str::to_owned) }
            }
            RecordKey::Activity(key) => Self::Activity(key.clone()),
            RecordKey::DiagnosticCheckpoint(id) => Self::DiagnosticCheckpoint(id.into()),
            RecordKey::Deadlock { position, ordinal } => Self::Deadlock { position: position.into(), ordinal },
            RecordKey::Operational { source, key } => Self::Operational { source: source.to_string(), key: key.into() },
            RecordKey::WaitCounter { source, wait_type } => {
                Self::WaitCounter { source: source.into(), wait_type: wait_type.into() }
            }
            RecordKey::Replication { source, key } => Self::Replication { source: source.into(), key },
            RecordKey::Setting { source, namespace, name } => {
                Self::Setting { source: source.into(), namespace: namespace.into(), name: name.into() }
            }
            RecordKey::Tuning { source, key } => Self::Tuning { source: source.into(), key },
            RecordKey::ObjectDefinition { source, key, .. } => {
                Self::ObjectDefinition { source: source.into(), key: key.into() }
            }
            RecordKey::CollectorConnection(original) => {
                Self::CollectorConnection { attempt: original.observation_id.clone() }
            }
            RecordKey::DerivedIncident { analysis_id, key } => {
                Self::DerivedIncident { analysis_id: analysis_id.into(), key }
            }
            RecordKey::DerivedFinding { analysis_id, key } => {
                Self::DerivedFinding { analysis_id: analysis_id.into(), key }
            }
            RecordKey::DerivedChange { analysis_id, key } => {
                Self::DerivedChange { analysis_id: analysis_id.into(), key }
            }
        }
    }
}

impl SourceIdentity<'_> {
    pub(super) fn record_id(&self, capture: &CaptureIdentity, key: RecordKey<'_>) -> Result<Option<OriginalDigest>> {
        let interval = match &self.observed.range {
            TelemetryRange::NativeInterval { interval } => {
                Some((&interval.native_id, canonical_time(&interval.from)?, canonical_time(&interval.until)?))
            }
            _ => None,
        };
        let observed = &capture.observation_id;
        let id = match key {
            RecordKey::QueryDefinition(id) | RecordKey::PlanDefinition(id) => id.to_owned(),
            RecordKey::Runtime(key) if key.references.is_resolved() => {
                self.scoped_id("runtime-native-row-v2", &(interval.ok_or_else(crate::invalid_page)?, &key.native))?
            }
            RecordKey::Waits { key, category } if key.references.is_resolved() => self
                .scoped_id("wait-native-row-v2", &(interval.ok_or_else(crate::invalid_page)?, &key.native, category))?,
            RecordKey::Runtime(_) | RecordKey::Waits { .. } => return Ok(None),
            RecordKey::ResourceSample { at, .. } if self.observed.sample_is_capture_local => {
                self.scoped_id("readable-resource-observation-v1", &(capture, at))?
            }
            RecordKey::ResourceSample { at, replica_id } => self.scoped_id("resource-sample-v1", &(at, replica_id))?,
            RecordKey::Activity(key) => self.point_id("activity-observation-v1", capture, &(observed, key))?,
            RecordKey::Deadlock { position, ordinal } => self.scoped_id("deadlock-event-v1", &(position, ordinal))?,
            RecordKey::DiagnosticCheckpoint(id) => {
                self.point_id("diagnostic-checkpoint-v1", capture, &(observed, id))?
            }
            RecordKey::Operational { source, key } => {
                self.point_id("state-observation-v1", capture, &(observed, source, key))?
            }
            RecordKey::WaitCounter { source, wait_type } => {
                self.point_id("wait-counter-observation-v1", capture, &(observed, source, wait_type))?
            }
            RecordKey::Replication { source, key } => {
                self.point_id("replication-observation-v1", capture, &(observed, source, key))?
            }
            RecordKey::Setting { source, namespace, name } => {
                self.point_id("setting-observation-v1", capture, &(observed, source, namespace, name))?
            }
            RecordKey::Tuning { source, key } => {
                self.point_id("tuning-observation-v1", capture, &(observed, source, key))?
            }
            RecordKey::ObjectDefinition { source, key, version } => {
                self.point_id("object-definition-v1", capture, &(source, key, version))?
            }
            RecordKey::CollectorConnection(original) => self.scoped_id("collector-connection-attempt-v1", original)?,
            RecordKey::DerivedIncident { analysis_id, key } => {
                self.scoped_id("derived-incident-v1", &(analysis_id, key))?
            }
            RecordKey::DerivedFinding { analysis_id, key } => {
                self.scoped_id("derived-finding-v1", &(analysis_id, key))?
            }
            RecordKey::DerivedChange { analysis_id, key } => {
                self.scoped_id("derived-change-v1", &(analysis_id, key))?
            }
        };
        Ok(Some(id.into()))
    }

    fn point_id(&self, domain: &str, capture: &CaptureIdentity, identity: &impl Serialize) -> Result<String> {
        if self.partition.is_qualified_for(self.target) {
            self.scoped_id(domain, identity)
        } else {
            // A point on an unknown member cannot be joined to another capture.
            self.scoped_id(domain, &(capture, identity))
        }
    }
}
