use super::{CaptureView, EvidencePresenter, Result, native, resources};

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn database_properties(&mut self) -> Result<()> {
        let analysis = resources::database_properties_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::database_properties(&analysis.report))
    }
}
