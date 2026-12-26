use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};
use super::{DeliveryProblem, EvidenceCapture};
use crate::evidence::{ArchivedReport, archived_report};
use culprit_check_kit::{
    own_reports::{OwnReport, SavedBody},
    presentation::memory_participants::participants,
};
use culprit_core::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_protocol::saved_report::Archive;

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn blocking(&mut self) -> Result<()> {
        let analysis = resources::blocking_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::blocking(&analysis.report))
    }

    pub(super) fn request_memory(&mut self) -> Result<()> {
        let analysis = resources::request_memory_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || participants(&analysis.report))
    }

    pub(super) fn session_memory(&mut self) -> Result<()> {
        let analysis = resources::session_memory_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || participants(&analysis.report))
    }

    pub(super) fn page_waits(&mut self, activity: Option<&EvidenceCapture>) -> Result<()> {
        let analysis = resources::page_waits_in(self.capture, activity, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::page_waits_value(&analysis.report, policy),
            || native::page_waits(&analysis.report),
        )
    }

    pub(super) fn page_wait_writers(&mut self) -> Result<()> {
        let analysis = resources::page_wait_writers(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::page_wait_writers(&analysis.report))
    }

    pub(super) fn page_task_holders(&mut self) -> Result<()> {
        let analysis = resources::page_task_holders_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::page_task_holders(&analysis.report))
    }

    /// A report that only its own engine has, which words it as text and as JSON.
    pub(super) fn engine_report(&mut self, asked: ArchivedReport) -> Result<()> {
        let kind = archived_report(asked).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let CollectedResourceAnalysis { context, report } =
            resources::engine_report_in(self.capture, self.roster, kind)?;
        let words = || report.text().all().join("\n");
        match kind.saved().map(|saved| saved.archive) {
            Some(Archive::Original(_)) => {
                self.output.emit(&CollectedResourceAnalysis { context, report: SavedBody(&report) }, words)
            }
            _ => self.redacted_projection(
                &context,
                |policy| Ok(wire::collected_section(&context, report.shown(policy).only()?)),
                words,
            ),
        }
    }

    pub(super) fn current_request_work(&mut self) -> Result<()> {
        let analysis = resources::current_request_work_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::current_request_work(&analysis.report))
    }

    pub(super) fn session_census(&mut self) -> Result<()> {
        let analysis = resources::session_census_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::session_census(&analysis.report))
    }

    pub(super) fn maintenance(&mut self) -> Result<()> {
        let analysis = resources::maintenance(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::maintenance(&analysis.report))
    }

    pub(super) fn maintenance_progress(&mut self) -> Result<()> {
        let analysis = resources::maintenance_progress_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::maintenance_progress(&analysis.report))
    }

    pub(super) fn maintenance_blocking(&mut self, blocking: Option<&EvidenceCapture>) -> Result<()> {
        let blocking = blocking.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        let analysis = resources::maintenance_blocking_in(self.capture, blocking, self.roster)?;
        self.output.emit(&analysis, || native::maintenance_blocking(&analysis.report))
    }
}
