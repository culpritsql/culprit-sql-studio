use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};
use crate::presentation::sections::brief_text;

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn storage(&mut self) -> Result<()> {
        let analysis = resources::storage_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::storage(&analysis.report))
    }

    pub(super) fn managed_instance_resources(&mut self) -> Result<()> {
        let analysis = resources::managed_instance_resources_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::managed_instance_resources::value(&analysis.report, policy),
            || native::managed_instance_resources(&analysis.report),
        )
    }

    pub(super) fn instance_resources(&mut self) -> Result<()> {
        let analysis = resources::instance_resources_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::instance_resources::value(&analysis.report, policy),
            || native::instance_resources(&analysis.report),
        )
    }

    pub(super) fn memory_clerks(&mut self) -> Result<()> {
        let analysis = resources::memory_clerks_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::memory_clerks(&analysis.report))
    }

    pub(super) fn tempdb_metadata_memory(&mut self) -> Result<()> {
        let analysis = resources::tempdb_metadata_memory_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::tempdb_metadata_memory(&analysis.report))
    }

    pub(super) fn performance_counters(&mut self) -> Result<()> {
        let analysis = resources::performance_counters_in(self.capture, self.roster)?;
        self.output.emit_section(
            &analysis.context,
            || wire::performance_counters::value(&analysis.report),
            || native::performance_counters(&analysis.report),
        )
    }

    pub(super) fn counter_ratios(&mut self) -> Result<()> {
        let analysis = resources::counter_ratios_in(self.capture, self.roster)?;
        self.output.emit_section(
            &analysis.context,
            || wire::counter_ratios::value(&analysis.report),
            || native::counter_ratios(&analysis.report),
        )
    }

    pub(super) fn hyperscale_log_components(&mut self) -> Result<()> {
        let analysis = resources::hyperscale_log_components_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || brief_text(&analysis.report))
    }

    pub(super) fn configured_log_rates(&mut self) -> Result<()> {
        let analysis = resources::configured_log_rates_in(self.capture, self.roster)?;
        self.output.emit_section(
            &analysis.context,
            || wire::configured_log_rates::value(&analysis.report),
            || native::configured_log_rates(&analysis.report),
        )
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
