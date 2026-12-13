//! One selected original resource-history read; native history never becomes an Operational snapshot.
#[cfg(test)]
export_bindings!(CapturedManagedInstanceResourceRead, RecordedManagedInstanceResourceRead,);

use super::{CollectionDescription, SourceObservation};
use crate::telemetry::{CapturedSnapshotOrigin, CapturedSnapshotPosition, TelemetryRecord};
use culprit_model::error::{Error, Result};
use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceHistory;
use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceSample;
use culprit_protocol::SampleHistoryHeader;
use culprit_protocol::{CollectionStop, DiagnosticCaptureRef};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

impl CollectionDescription {
    pub(crate) fn managed_instance_history(&self) -> Result<&MssqlManagedInstanceResourceHistory> {
        let SourceObservation::SampleHistory {
            header: SampleHistoryHeader::BoundedSource { .. },
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(history))),
        } = &self.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        self.partition_is_consistent()
            .then_some(history.as_ref())
            .ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}

fn validate_managed_instance_resource_rows<'a>(
    source: &'a CollectionDescription,
    rows: &[MssqlManagedInstanceResourceSample],
    read_complete: bool,
) -> Result<&'a MssqlManagedInstanceResourceHistory> {
    let history = source.managed_instance_history()?;
    history.validate_rows(rows, read_complete)?;
    Ok(history)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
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
        read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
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
#[derive(culprit_model::EngineOwners)]
pub enum RecordedManagedInstanceResourceRead {
    Captured { read: Box<CapturedManagedInstanceResourceRead> },
    Unavailable { reason: culprit_model::i18n::Message },
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
