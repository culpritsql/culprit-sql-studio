use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};
use super::{DeliveryProblem, EvidenceCapture};

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn blocking(&mut self) -> Result<()> {
        let analysis = resources::blocking_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::blocking(&analysis.report))
    }

    pub(super) fn request_memory(&mut self) -> Result<()> {
        let analysis = resources::request_memory_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::participants(&analysis.report))
    }

    pub(super) fn session_memory(&mut self) -> Result<()> {
        let analysis = resources::session_memory_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::participants(&analysis.report))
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

    pub(super) fn task_space(&mut self) -> Result<()> {
        let analysis = resources::task_space_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::task_space_value(&analysis.report, policy),
            || native::task_space(&analysis.report),
        )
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
