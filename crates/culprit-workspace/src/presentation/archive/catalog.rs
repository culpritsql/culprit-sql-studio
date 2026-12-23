use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};
use crate::presentation::{
    mask::IdentityMasker,
    sections::{brief_json, brief_text, projected},
};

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

    pub(super) fn table_memory(&mut self) -> Result<()> {
        let analysis = resources::table_memory_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::table_memory::value(&analysis.report, policy),
            || native::table_memory(&analysis.report),
        )
    }

    pub(super) fn columnstore_rowgroups(&mut self) -> Result<()> {
        let analysis = resources::columnstore_rowgroups_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::columnstore_rowgroups(&analysis.report))
    }

    pub(super) fn full_text_populations(&mut self) -> Result<()> {
        let analysis = resources::full_text_populations_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::full_text_populations(&analysis.report))
    }

    pub(super) fn pool_settings(&mut self) -> Result<()> {
        let analysis = resources::pool_settings_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| brief_json(&projected(&analysis.report, Some(policy), &IdentityMasker::unstamped())),
            || brief_text(&analysis.report),
        )
    }
}
