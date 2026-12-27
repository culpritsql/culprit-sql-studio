use crate::retained_synthesis::collected_resources::engine_report_in;
use crate::{
    EngineReport, EngineReportKind, WindowMemoryClerkPoint, WindowStoragePoint,
    telemetry::{SnapshotDataset, StorageRead},
};
use crate::{WindowTelemetry, evidence::EvidenceCapture, warehouse_projection::BuiltinWarehouseProjection};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::error::Result;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_protocol::{
    DiagnosticCaptureRef, WarehouseWindowGap, WindowMemoryGrantKind, WindowMemoryGrantPoint, WindowNativeClock,
};
use culprit_protocol::{WarehouseProjection, WindowJobsPoint};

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
                    let kind = EngineReportKind::Mssql(MssqlReportKind::Storage);
                    let read = holds_storage.then(|| engine_report_in(capture, roster, kind));
                    if let Some(analysis) = self.explained(read, gaps)?
                        && let EngineReport::Mssql(MssqlReport::Storage(report)) = analysis.report
                    {
                        telemetry.storage.push(WindowStoragePoint {
                            original: self.reference()?,
                            native_clock: self.native_clock.clone(),
                            read_complete: capture.is_read_complete(),
                            report: *report,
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
                    for (kind, window) in EngineReportKind::in_windows(dataset) {
                        let report = engine_report_in(capture, roster, kind)
                            .and_then(|analysis| window.participants(&analysis.report).cloned());
                        self.append_memory(window.kind, report, telemetry, gaps)?;
                    }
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
            Some(Err(_)) => name_unexplained(self.capture, gaps).map(|()| None),
        }
    }

    fn append_memory(
        &self,
        kind: WindowMemoryGrantKind,
        report: Result<MemoryParticipantsReport>,
        telemetry: &mut WindowTelemetry,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<()> {
        if let Some(report) = self.explained(Some(report), gaps)? {
            telemetry.memory_grants.push(WindowMemoryGrantPoint {
                original: self.reference()?,
                native_clock: self.native_clock.clone(),
                read_complete: self.capture.is_read_complete(),
                kind,
                report,
            });
        }
        Ok(())
    }
}

/// The window lists a capture that it can't explain. One capture can hold several reads, and it's listed once.
pub(super) fn name_unexplained(capture: &EvidenceCapture, gaps: &mut Vec<WarehouseWindowGap>) -> Result<()> {
    let original = culprit_evidence::original_projection::references::from_capture(capture)?;
    let names_it = |gap: &WarehouseWindowGap| match gap {
        WarehouseWindowGap::UnsupportedOriginal { original: named } => *named == original,
        _ => false,
    };
    if !gaps.iter().any(names_it) {
        gaps.push(WarehouseWindowGap::UnsupportedOriginal { original });
    }
    Ok(())
}
