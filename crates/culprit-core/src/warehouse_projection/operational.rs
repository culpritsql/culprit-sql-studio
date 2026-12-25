use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::{
    WindowMemoryClerkPoint, WindowSpillPoint, WindowStoragePoint,
    telemetry::{SnapshotDataset, StorageRead},
};
use crate::{WindowTelemetry, evidence::EvidenceCapture, warehouse_projection::BuiltinWarehouseProjection};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::error::Result;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_protocol::{
    DiagnosticCaptureRef, OperationalWindowRead, WarehouseWindowGap, WindowMemoryGrantKind, WindowMemoryGrantPoint,
    WindowNativeClock,
};
use culprit_protocol::{WarehouseProjection, WindowJobsPoint};

/// A warehouse row and its interpretation are registered together by the native owner.
pub(super) struct MemoryProjection {
    pub kind: WindowMemoryGrantKind,
    pub analyze:
        fn(&EvidenceCapture, &culprit_model::Roster) -> Result<CollectedResourceAnalysis<MemoryParticipantsReport>>,
}

pub(super) struct WindowCapture<'a> {
    pub capture: &'a EvidenceCapture,
    pub native_clock: &'a WindowNativeClock,
    pub roster: &'a culprit_model::Roster,
}

impl WindowCapture<'_> {
    pub(super) fn reference(&self) -> Result<DiagnosticCaptureRef> {
        culprit_evidence::original_projection::references::from_capture(self.capture)
    }

    pub(super) fn append_observations(
        &self,
        captures: &[&EvidenceCapture],
        projection: &BuiltinWarehouseProjection,
        telemetry: &mut WindowTelemetry,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<()> {
        let capture = self.capture;
        let roster = self.roster;
        let source = capture.source();
        if capture.families().contains(&EvidenceFamily::OperationalSamples)
            && let Some(snap) = source.observation.snapshot()
        {
            match snap.dataset {
                SnapshotDataset::Operational => {
                    let holds_storage = snap.sources.iter().any(|read| StorageRead::recognizes(&read.source));
                    let read = holds_storage
                        .then(|| crate::retained_synthesis::collected_resources::storage_in(capture, roster));
                    if let Some(analysis) = self.explained(read, gaps)? {
                        telemetry.storage.push(WindowStoragePoint {
                            original: self.reference()?,
                            native_clock: self.native_clock.clone(),
                            read_complete: capture.is_read_complete(),
                            report: *analysis.report,
                        });
                    }
                    if let Some(analysis) = self.explained(self.memory_clerks(&snap.sources), gaps)? {
                        telemetry.memory_clerks.push(WindowMemoryClerkPoint {
                            original: self.reference()?,
                            native_clock: self.native_clock.clone(),
                            read_complete: capture.is_read_complete(),
                            report: *analysis.report,
                        });
                    }
                }
                SnapshotDataset::Jobs => {
                    let analysis = crate::retained_synthesis::collected_resources::jobs_in(capture, roster)?;
                    telemetry.jobs.push(WindowJobsPoint {
                        original: self.reference()?,
                        native_clock: self.native_clock.clone(),
                        read_complete: capture.is_read_complete(),
                        section: culprit_model::presentation::section::public_jobs(&analysis.section),
                    });
                }
                dataset => {
                    if let Some(read) = projection.operational_read(dataset) {
                        self.append_native(read, captures, projection, telemetry, gaps)?;
                    }
                }
            }
        }

        Ok(())
    }

    /// What a read says, or `None` when the capture holds no such read. The window names a read that nobody can explain.
    pub(super) fn explained<T>(
        &self,
        read: Option<Result<T>>,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<Option<T>> {
        match read {
            None => Ok(None),
            Some(Ok(analysis)) => Ok(Some(analysis)),
            Some(Err(_)) => {
                let original = self.reference()?;
                let names_it = |gap: &WarehouseWindowGap| match gap {
                    WarehouseWindowGap::UnsupportedOriginal { original: named } => *named == original,
                    _ => false,
                };
                // One capture can hold several reads.
                if !gaps.iter().any(names_it) {
                    gaps.push(WarehouseWindowGap::UnsupportedOriginal { original });
                }
                Ok(None)
            }
        }
    }

    fn append_native(
        &self,
        read: OperationalWindowRead,
        captures: &[&EvidenceCapture],
        projection: &BuiltinWarehouseProjection,
        telemetry: &mut WindowTelemetry,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<()> {
        let memory = match read {
            OperationalWindowRead::RequestGrants => super::mssql::MEMORY,
            OperationalWindowRead::SessionMemory => super::mysql::MEMORY,
            OperationalWindowRead::CompletedSpills => {
                if let Some(analysis) = self.explained(Some(self.completed_spills(captures, projection)), gaps)? {
                    telemetry.spills.push(WindowSpillPoint {
                        original: self.reference()?,
                        native_clock: self.native_clock.clone(),
                        read_complete: self.capture.is_read_complete(),
                        report: analysis.report,
                    });
                }
                return Ok(());
            }
        };
        if let Some(analysis) = self.explained(Some((memory.analyze)(self.capture, self.roster)), gaps)? {
            telemetry.memory_grants.push(WindowMemoryGrantPoint {
                original: self.reference()?,
                native_clock: self.native_clock.clone(),
                read_complete: self.capture.is_read_complete(),
                kind: memory.kind,
                report: analysis.report,
            });
        }
        Ok(())
    }
}
