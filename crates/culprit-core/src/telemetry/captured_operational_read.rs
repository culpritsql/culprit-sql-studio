//! Canonical OperationalSamples snapshot positions; independent of live observations and native read rights.
#[cfg(test)]
export_bindings!(CapturedOperationalRead, RecordedOperationalRead,);

use super::{
    CapturedSnapshotOrigin, CapturedSnapshotPosition, CollectionDescription, Deserialize, Error, Result, Serialize,
    SourceObservation, TS, TelemetryRecord,
};
use crate::telemetry::valid_key;
use culprit_model::{CaptureIdentity, coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_protocol::{
    CollectionBudget, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, TelemetryStream,
    capture_history::{CaptureHistory, RecordedCapture},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct CapturedOperationalRead {
    pub origin: CapturedSnapshotOrigin,
    pub description: CollectionDescription,
    pub observations: Vec<crate::Observation>,
    /// Body completeness is independent of each original native source's visibility.
    pub read_complete: bool,
}
impl CapturedOperationalRead {
    /// The caller authenticates the exact original capture, manifest and row membership before conversion.
    /// No new receipt is issued, and a partial retained body never rewrites original native counts.
    pub fn captured(
        description: CollectionDescription,
        capture: DiagnosticCaptureRef,
        positions: Vec<CapturedSnapshotPosition>,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> Result<Self> {
        let origin = CapturedSnapshotOrigin::captured(&description, capture, positions)?;
        let read = Self { origin, description, observations, read_complete };
        read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    pub fn is_valid(&self) -> bool {
        self.accepts_rows() && self.origin.validate(&self.description, self.records(), self.read_complete).is_ok()
    }

    pub fn context(&self) -> Result<NativeReadContext> {
        self.description.snapshot_read_context()
    }

    pub fn source_coverage(&self, name: &str) -> Option<&StateSourceCoverage> {
        self.description.observation.snapshot()?.sources.iter().find(|coverage| coverage.source == name)
    }

    pub fn captured_references(&self) -> Result<Vec<DiagnosticEvidenceRef>> {
        if !self.accepts_rows() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.origin.references(&self.description, self.records(), self.read_complete)
    }

    fn records(&self) -> impl Iterator<Item = TelemetryRecord> + '_ {
        self.observations.iter().cloned().map(TelemetryRecord::Operational)
    }

    fn accepts_rows(&self) -> bool {
        let Some(header) = self.description.observation.snapshot() else {
            return false;
        };
        if header.dataset.stream() != TelemetryStream::OperationalSamples
            || !header.is_valid()
            || !self.description.target.is_valid()
            || !self.description.partition_is_consistent()
            || !self.description.observation.covers_request()
            || !valid_key(&self.description.source)
            || header.records > CollectionBudget::upper_limits().max_snapshot_rows
        {
            return false;
        }
        let retained_scope = match &self.description.observation {
            SourceObservation::Snapshot { header: None, scope, .. } => scope.as_ref(),
            _ => None,
        };
        let mut counts = header
            .sources
            .iter()
            .map(|coverage| (coverage.source.as_str(), (coverage, 0usize)))
            .collect::<BTreeMap<_, _>>();
        let mut keys = BTreeSet::new();
        for row in &self.observations {
            let Some((coverage, count)) = counts.get_mut(row.source.as_str()) else {
                return false;
            };
            if !row.is_valid()
                || retained_scope.is_some_and(|scope| !scope.accepts_retained_operational_row(header, row))
                || !matches!(
                    coverage.state,
                    culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Partial
                )
                || !keys.insert((row.source.as_str(), row.key.as_str()))
                || *count >= coverage.records as usize
            {
                return false;
            }
            *count += 1;
        }
        counts.values().all(|(coverage, count)| {
            *count <= coverage.records as usize && (!self.read_complete || *count == coverage.records as usize)
        })
    }
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;

/// A saved family retains complete original evidence or an explicit withdrawal; no masked receipt is issued.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum RecordedOperationalRead {
    Captured { read: Box<CapturedOperationalRead> },
    Unavailable { reason: culprit_model::i18n::Message },
}

/// Bounded saved attachments do not change the Outbox/store retention or native collection limits.
pub const MAX_RECORDED_OPERATIONAL_READS: usize = 32;

impl RecordedCapture for RecordedOperationalRead {
    fn capture_identity(&self) -> Option<&CaptureIdentity> {
        match self {
            Self::Captured { read } => Some(&read.origin.capture.capture),
            Self::Unavailable { .. } => None,
        }
    }
}

impl RecordedOperationalRead {
    pub(crate) fn replay<'a>(records: impl IntoIterator<Item = &'a Self>) -> Vec<Result<&'a Self>> {
        CaptureHistory::classify(records).into_entries()
    }

    pub(crate) fn prepare_append<'a>(
        records: impl IntoIterator<Item = &'a Self>,
        read: Box<CapturedOperationalRead>,
    ) -> Result<Option<Self>> {
        if !read.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let candidate = Self::Captured { read };
        let append = CaptureHistory::classify(records).requires_append(&candidate, MAX_RECORDED_OPERATIONAL_READS)?;
        Ok(append.then_some(candidate))
    }
}

pub fn append_recorded_operational_read(
    originals: &mut Vec<RecordedOperationalRead>,
    read: Box<CapturedOperationalRead>,
) -> Result<()> {
    if let Some(record) = RecordedOperationalRead::prepare_append(originals.iter(), read)? {
        originals.push(record);
    }
    Ok(())
}
