use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn storage(&mut self) -> Result<()> {
        let analysis = resources::storage_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::storage(&analysis.report))
    }

    pub(super) fn connection_outcomes(&mut self) -> Result<()> {
        let analysis = resources::connection_outcomes_in(self.capture, self.roster)?;
        self.output.emit_projected(
            || {
                let report = wire::connection_outcomes::value(&analysis.report, &analysis.context.range_id)?;
                Ok(wire::collected_section(&analysis.context, report))
            },
            || native::connection_outcomes(&analysis.report),
        )
    }
}
