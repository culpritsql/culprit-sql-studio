use crate::retained_synthesis::collected_resources::{ReportCompanions, engine_report_in, engine_report_with_in};
use crate::{
    EngineReport, EngineReportKind, WindowTelemetry, evidence::EvidenceCapture, telemetry::SnapshotDataset,
    warehouse_projection::BuiltinWarehouseProjection,
};
use culprit_evidence::{analytical::evidence::EvidenceFamily, original_projection::statements::CompanionSelection};
use culprit_model::{
    ErrorDetail,
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
};
use culprit_protocol::{
    DiagnosticCaptureRef, NativeReadContext, WarehouseProjection, WarehouseWindowGap, WindowEngineReport,
    WindowJobsPoint, WindowMemoryGrantPoint, WindowNativeClock,
    saved_report::{RetainedDefinition, SavedWindow},
};

/// Read only candidate headers once for a window. The selected companion is authenticated with its primary.
pub(super) struct WindowDefinitions<'a>(Vec<(&'a EvidenceCapture, NativeReadContext)>);

impl<'a> WindowDefinitions<'a> {
    pub(super) fn collect(
        captures: &[&'a EvidenceCapture],
        projection: &BuiltinWarehouseProjection,
        gaps: &mut Vec<WarehouseWindowGap>,
        check_cancelled: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        let mut candidates = Vec::new();
        for &candidate in captures {
            if !candidate.families().contains(&EvidenceFamily::ObjectDefinitions) || !candidate.is_read_complete() {
                continue;
            }
            let source = candidate.source();
            let Some(snapshot) = source.observation.snapshot() else { continue };
            if !projection.spill_definitions(snapshot.dataset) {
                continue;
            }
            check_cancelled()?;
            match source.snapshot_read_context() {
                Ok(context) => candidates.push((candidate, context)),
                Err(_) => name_unexplained(candidate, gaps)?,
            }
        }
        Ok(Self(candidates))
    }

    fn for_capture(&self, primary: &EvidenceCapture) -> Result<Option<&'a EvidenceCapture>> {
        let context = primary.source().snapshot_read_context()?;
        let mut choices = CompanionSelection::definitions(&context)?;
        for (index, (candidate, context)) in self.0.iter().enumerate() {
            if primary.require_independent_inputs(&[Some(*candidate)]).is_ok() {
                choices.offer(index, context)?;
            }
        }
        Ok(choices.selected().map(|index| self.0[index].0))
    }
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
        definitions: &WindowDefinitions<'_>,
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
                        self.append_report(kind, part, definitions, telemetry, gaps)?;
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

    fn report(
        &self,
        kind: EngineReportKind,
        definitions: &WindowDefinitions<'_>,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<Option<EngineReport>> {
        let primary = || engine_report_in(self.capture, self.roster, kind).map(|analysis| analysis.report);
        let role = kind.saved().and_then(|saved| saved.related);
        if role.and_then(RetainedDefinition::for_primary) != Some(RetainedDefinition::CachedStatement) {
            return self.explained(Some(primary()), gaps);
        }
        let Some(selected) = definitions.for_capture(self.capture)? else {
            return self.explained(Some(primary()), gaps);
        };
        let companions = ReportCompanions::from_archive(role, None, None, Some(selected))?;
        match engine_report_with_in(self.capture, companions, self.roster, kind) {
            Ok(analysis) => Ok(Some(analysis.report)),
            Err(error) => match error.detail {
                // Only an independently readable primary can survive an unsupported companion.
                Some(
                    ErrorDetail::Delivery(
                        DeliveryProblem::Integrity
                        | DeliveryProblem::UnsupportedSchema
                        | DeliveryProblem::InvalidContract,
                    )
                    | ErrorDetail::CollectionStopped(CollectionStop::InvalidPage),
                ) => {
                    let counters = self.explained(Some(primary()), gaps)?;
                    if counters.is_some() {
                        name_unexplained(selected, gaps)?;
                    }
                    Ok(counters)
                }
                _ => Err(error),
            },
        }
    }

    /// A report that only this capture's engine has, where its declaration says that a window shows it.
    fn append_report(
        &self,
        kind: EngineReportKind,
        part: &SavedWindow<EngineReport>,
        definitions: &WindowDefinitions<'_>,
        telemetry: &mut WindowTelemetry,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<()> {
        let Some(report) = self.report(kind, definitions, gaps)? else { return Ok(()) };
        let (native_clock, read_complete) = (self.native_clock.clone(), self.capture.is_read_complete());
        match part {
            SavedWindow::Listed => {
                let original = self.reference()?;
                let point = WindowEngineReport { original, native_clock, read_complete, report };
                telemetry.engine_reports.push(point);
            }
            SavedWindow::Memory(memory) => {
                let held = memory.participants(&report).cloned();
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
