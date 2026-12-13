//! Original captured positions are never rewritten as native read positions or repaired after masking.
use super::{
    CollectionDescription, Deserialize, DiagnosticEvidenceRef, Result, Serialize, TS, cached_statement_read_id,
    invalid, runtime_snapshot, valid_digest,
};
use crate::telemetry::TelemetryRecord;
use culprit_protocol::captured_snapshot::CapturedSnapshotOrigin;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum CachedRuntimeReadOrigin {
    /// Opaque identity issued by the native read owner; not an epoch or an authenticated archive receipt.
    NativeRead { read_id: String },
    /// The source digest pins the original descriptor, including its independent read clocks and coverage.
    /// Compact row positions pin canonical exported bytes without repeating capture/source/native-key tuples.
    Captured(CapturedSnapshotOrigin),
}

impl CachedRuntimeReadOrigin {
    pub(super) fn read_id(&self) -> Result<String> {
        match self {
            Self::NativeRead { read_id } if valid_digest(read_id) => Ok(read_id.clone()),
            Self::Captured(origin) if origin.capture.is_valid() => cached_statement_read_id(&origin.capture.capture),
            _ => Err(culprit_model::locate_error!(invalid())),
        }
    }

    pub(super) fn matches(
        &self,
        source: &CollectionDescription,
        rows: &[crate::Observation],
        read_complete: bool,
    ) -> bool {
        match self {
            Self::NativeRead { read_id } => valid_digest(read_id),
            Self::Captured(origin) => {
                runtime_snapshot(source).is_some()
                    && origin
                        .validate(source, rows.iter().cloned().map(TelemetryRecord::Operational), read_complete)
                        .is_ok()
            }
        }
    }

    pub(super) fn references(
        &self,
        source: &CollectionDescription,
        rows: &[crate::Observation],
        read_complete: bool,
    ) -> Result<Option<Vec<DiagnosticEvidenceRef>>> {
        match self {
            Self::NativeRead { read_id } if valid_digest(read_id) => Ok(None),
            Self::Captured(origin) => {
                runtime_snapshot(source).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
                origin
                    .references(source, rows.iter().cloned().map(TelemetryRecord::Operational), read_complete)
                    .map(Some)
            }
            _ => Err(culprit_model::locate_error!(invalid())),
        }
    }
}
