//! One selected original resource-history read; native history never becomes an Operational snapshot.
use super::{
    CollectionDescription, MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceSample, SourceObservation,
};
use crate::telemetry::{CapturedSnapshotOrigin, CapturedSnapshotPosition, SampleHistoryHeader, TelemetryRecord};
use crate::{Error, Result};
use culprit_protocol::{CollectionStop, DiagnosticCaptureRef};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) fn managed_instance_history(source: &CollectionDescription) -> Result<&MssqlManagedInstanceResourceHistory> {
    let SourceObservation::SampleHistory {
        header: SampleHistoryHeader::BoundedSource { .. },
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
    } = &source.observation
    else {
        return Err(crate::locate_error!(invalid()));
    };
    source.partition_is_consistent().then_some(history.as_ref()).ok_or_else(|| crate::locate_error!(invalid()))
}

pub(crate) fn validate_managed_instance_sample(
    source: &CollectionDescription,
    sample: &MssqlManagedInstanceResourceSample,
) -> Result<()> {
    managed_instance_history(source)?.accepts(sample).then_some(()).ok_or_else(|| crate::locate_error!(invalid()))
}

fn validate_managed_instance_resource_rows<'a>(
    source: &'a CollectionDescription,
    rows: &[MssqlManagedInstanceResourceSample],
    read_complete: bool,
) -> Result<&'a MssqlManagedInstanceResourceHistory> {
    let history = managed_instance_history(source)?;
    history.validate_rows(rows, read_complete)?;
    Ok(history)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CapturedManagedInstanceResourceRead {
    pub origin: CapturedSnapshotOrigin,
    pub description: CollectionDescription,
    pub observations: Vec<MssqlManagedInstanceResourceSample>,
    pub read_complete: bool,
}
impl CapturedManagedInstanceResourceRead {
    /// The caller authenticates the original manifest and positions. No replacement receipt is issued.
    pub fn captured(
        description: CollectionDescription,
        capture: DiagnosticCaptureRef,
        positions: Vec<CapturedSnapshotPosition>,
        observations: Vec<MssqlManagedInstanceResourceSample>,
        read_complete: bool,
    ) -> Result<Self> {
        let origin = CapturedSnapshotOrigin::captured(&description, capture, positions)?;
        let read = Self { origin, description, observations, read_complete };
        read.is_valid().then_some(read).ok_or_else(|| crate::locate_error!(invalid()))
    }
    pub fn is_valid(&self) -> bool {
        validate_managed_instance_resource_rows(&self.description, &self.observations, self.read_complete).is_ok()
            && self
                .origin
                .validate(
                    &self.description,
                    self.observations.iter().cloned().map(TelemetryRecord::from),
                    self.read_complete,
                )
                .is_ok()
    }
}

/// A single explicitly selected history original, or complete withdrawal of that original when sharing.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum RecordedManagedInstanceResourceRead {
    Captured { read: Box<CapturedManagedInstanceResourceRead> },
    Unavailable { reason: crate::i18n::Message },
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
