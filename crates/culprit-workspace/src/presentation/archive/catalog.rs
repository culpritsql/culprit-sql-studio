use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn indexed_views(&mut self) -> Result<()> {
        let analysis = resources::indexed_views_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::indexed_views::value(&analysis.report, policy),
            || native::indexed_views(&analysis.report),
        )
    }

    pub(super) fn index_configuration(&mut self) -> Result<()> {
        let analysis = resources::index_configuration_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::index_configuration::value(&analysis.report, policy),
            || native::index_configuration(&analysis.report),
        )
    }

    pub(super) fn table_temporal(&mut self) -> Result<()> {
        let analysis = resources::table_temporal_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::table_temporal(&analysis.report))
    }

    pub(super) fn table_full_text(&mut self) -> Result<()> {
        let analysis = resources::table_full_text_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::table_full_text(&analysis.report))
    }

    pub(super) fn database_properties(&mut self) -> Result<()> {
        let analysis = resources::database_properties_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::database_properties(&analysis.report))
    }
}
