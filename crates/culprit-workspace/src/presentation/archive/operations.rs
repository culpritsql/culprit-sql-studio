use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn incident_history(&mut self) -> Result<()> {
        let analysis = resources::incident_history_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::incident_history(&analysis.report))
    }

    pub(super) fn memory_failures(&mut self) -> Result<()> {
        let analysis = resources::memory_failures_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::retained(&analysis.report))
    }

    pub(super) fn native_failures(&mut self) -> Result<()> {
        let analysis = resources::native_failures_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::retained(&analysis.report))
    }

    pub(super) fn jobs(&mut self) -> Result<()> {
        let analysis = resources::jobs_in(self.capture, self.roster)?;
        self.output.emit_projected(
            || {
                Ok(serde_json::json!({
                    "context": analysis.context,
                    "section": culprit_model::presentation::section::public_jobs(&analysis.section),
                    "execution_assessment": analysis.report.executions.assessment,
                    "read_bounds": {
                        "from": analysis.report.context.observed_from,
                        "until": analysis.report.context.observed_until,
                    },
                }))
            },
            || native::archived_jobs(&analysis),
        )
    }

    pub(super) fn replication(&mut self) -> Result<()> {
        let analysis = resources::replication_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::replication_value(&analysis.report, policy),
            || native::replication(&analysis.report),
        )
    }

    pub(super) fn wait_counters(&mut self) -> Result<()> {
        let analysis = resources::wait_counters_in(self.capture, self.roster)?;
        self.output.emit_section(
            &analysis.context,
            || wire::wait_counters::value(&analysis.report),
            || native::wait_counters(&analysis.report),
        )
    }

    pub(super) fn group_replication(&mut self) -> Result<()> {
        let analysis = resources::group_replication_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::member_replication::value(analysis.report.public_view(), policy),
            || native::member_replication(analysis.report.public_view()),
        )
    }

    pub(super) fn galera(&mut self) -> Result<()> {
        let analysis = resources::galera_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::member_replication::value(analysis.report.public_view(), policy),
            || native::member_replication(analysis.report.public_view()),
        )
    }

    pub(super) fn backup_history(&mut self) -> Result<()> {
        let analysis = resources::backup_history_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::backup_history(&analysis.report))
    }

    pub(super) fn tuning(&mut self) -> Result<()> {
        let analysis = resources::tuning_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::tuning(&analysis.report))
    }

    pub(super) fn cleanup(&mut self) -> Result<()> {
        let analysis = resources::cleanup_in(self.capture, self.roster)?;
        self.redacted_section(
            &analysis.context,
            |policy| wire::cleanup_value(&analysis.report, policy),
            || native::cleanup(&analysis.report),
        )
    }
}
