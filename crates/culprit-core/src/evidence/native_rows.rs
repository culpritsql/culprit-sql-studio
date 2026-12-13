use super::EvidenceCapture;
use crate::telemetry::*;
use culprit_evidence::reader_contract::archive::{ArchiveDomain, ArchivedRow};
use culprit_protocol::connection_control::CollectorConnectionObservation;

pub trait NativeCaptureRows {
    fn derived_description(&self) -> Option<&culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription>;
    fn derived_incidents(&self) -> impl Iterator<Item = &crate::DerivedIncident>;
    fn derived_findings(&self) -> impl Iterator<Item = &crate::DerivedFinding>;
    fn collector_connections(&self) -> impl Iterator<Item = &CollectorConnectionObservation>;
    fn derived_changes(&self) -> impl Iterator<Item = &crate::DerivedChange>;
}

impl NativeCaptureRows for EvidenceCapture {
    /// The authenticated original synthesis header, including declared counts, independent clocks and output
    /// coverage. It describes the source capture, not which families this caller selected or completely read.
    fn derived_description(&self) -> Option<&culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription> {
        self.source().observation.envelope().diagnosis()
    }
    /// Successfully verified selected rows only. Empty iteration does not establish evaluated-empty output;
    /// inspect captured_rows, read gaps and the original derived output coverage independently.
    fn derived_incidents(&self) -> impl Iterator<Item = &crate::DerivedIncident> {
        self.records().iter().filter_map(|row| match NativeRange::published(&row.row().record)? {
            ArchivedRow::Incident(row) => Some(row),
            _ => None,
        })
    }
    fn derived_findings(&self) -> impl Iterator<Item = &crate::DerivedFinding> {
        self.records().iter().filter_map(|row| match NativeRange::published(&row.row().record)? {
            ArchivedRow::Finding(row) => Some(row),
            _ => None,
        })
    }
    /// Exact collector attempt observations only; missing rows/ledgers never establish native health.
    fn collector_connections(&self) -> impl Iterator<Item = &CollectorConnectionObservation> {
        self.records().iter().filter_map(|row| match &row.row().record {
            TelemetryRecord::CollectorConnection(row) => Some(row.as_ref()),
            _ => None,
        })
    }
    fn derived_changes(&self) -> impl Iterator<Item = &crate::DerivedChange> {
        self.records().iter().filter_map(|row| match NativeRange::published(&row.row().record)? {
            ArchivedRow::Change(row) => Some(row),
            _ => None,
        })
    }
}
