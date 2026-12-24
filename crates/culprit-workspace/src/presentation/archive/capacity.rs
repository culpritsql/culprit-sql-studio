use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};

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
