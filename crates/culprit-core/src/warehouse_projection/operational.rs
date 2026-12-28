use crate::retained_synthesis::collected_resources::{ReportCompanions, engine_report_in, engine_report_with_in};
use crate::{
    EngineReport, EngineReportKind, WindowTelemetry, evidence::EvidenceCapture, telemetry::SnapshotDataset,
    warehouse_projection::BuiltinWarehouseProjection,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::error::Result;
use culprit_protocol::{
    DiagnosticCaptureRef, WarehousePrimary, WarehouseProjection, WarehouseWindowGap, WindowEngineReport,
    WindowJobsPoint, WindowMemoryGrantPoint, WindowNativeClock, saved_report::SavedWindow,
};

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
                SnapshotDataset::Jobs => {
                    let analysis = crate::retained_synthesis::collected_resources::jobs_in(capture, roster)?;
                    telemetry.jobs.push(WindowJobsPoint {
                        original: self.reference()?,
                        native_clock: self.native_clock.clone(),
                        read_complete: capture.is_read_complete(),
                        section: culprit_model::presentation::section::public_jobs(&analysis.section),
                    });
                }
                _ => {
                    for (kind, part) in EngineReportKind::in_windows(source) {
                        self.append_report(kind, part, captures, projection, telemetry, gaps)?;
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

    /// A report that only this capture's engine has, where its declaration says that a window shows it.
    fn append_report(
        &self,
        kind: EngineReportKind,
        part: &SavedWindow<EngineReport>,
        captures: &[&EvidenceCapture],
        projection: &BuiltinWarehouseProjection,
        telemetry: &mut WindowTelemetry,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<()> {
        let report = if kind.saved().and_then(|saved| saved.related) == Some(WarehousePrimary::CachedStatements) {
            let definitions = captures.iter().copied().find(|candidate| {
                candidate.range_id() != self.capture.range_id()
                    && candidate.families().contains(&EvidenceFamily::ObjectDefinitions)
                    && candidate
                        .source()
                        .observation
                        .snapshot()
                        .is_some_and(|snapshot| projection.spill_definitions(snapshot.dataset))
            });
            // The definitions only name the statements. The counters are explained without them too.
            definitions
                .and_then(|definitions| {
                    let companions = ReportCompanions { object_definitions: Some(definitions), ..Default::default() };
                    engine_report_with_in(self.capture, companions, self.roster, kind).ok()
                })
                .map_or_else(|| engine_report_with_in(self.capture, ReportCompanions::default(), self.roster, kind), Ok)
                .map(|analysis| analysis.report)
        } else {
            engine_report_in(self.capture, self.roster, kind).map(|analysis| analysis.report)
        };
        let (native_clock, read_complete) = (self.native_clock.clone(), self.capture.is_read_complete());
        match part {
            SavedWindow::Listed => {
                if let Some(report) = self.explained(Some(report), gaps)? {
                    let original = self.reference()?;
                    let point = WindowEngineReport { original, native_clock, read_complete, report };
                    telemetry.engine_reports.push(point);
                }
            }
            SavedWindow::Memory(memory) => {
                let held = report.and_then(|report| memory.participants(&report).cloned());
                if let Some(report) = self.explained(Some(held), gaps)? {
                    let (original, kind) = (self.reference()?, memory.kind);
                    let point = WindowMemoryGrantPoint { original, native_clock, read_complete, kind, report };
                    telemetry.memory_grants.push(point);
                }
            }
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
