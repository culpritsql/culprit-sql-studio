use super::{CaptureView, DeliveryProblem, EvidenceCapture, EvidencePresenter, Result, native, resources, wire};
use crate::evidence::{
    ArchivedReport, CollectedEngineReport, ReportCompanions, archived_report, capture::ReadCaptures,
};
use culprit_check_kit::own_reports::{OwnReport, SavedBody};
use culprit_model::t;
use culprit_protocol::{WarehousePrimary, saved_report::Archive};

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn blocking(&mut self) -> Result<()> {
        let analysis = resources::blocking_in(self.capture, self.roster)?;
        self.output.emit(&analysis, || native::blocking(&analysis.report))
    }

    /// A report that only its own engine has, which words it as text and as JSON.
    pub(super) fn engine_report(&mut self, asked: ArchivedReport, captures: &ReadCaptures) -> Result<()> {
        let kind = archived_report(asked).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        let companions = match asked.primary {
            Some(WarehousePrimary::PageWaits) => {
                ReportCompanions { activity: captures.activity.as_ref(), ..Default::default() }
            }
            Some(WarehousePrimary::CacheEntryMemory) => {
                ReportCompanions { baseline: captures.baseline.as_ref(), ..Default::default() }
            }
            Some(WarehousePrimary::QueryCompilation) => ReportCompanions {
                baseline: captures.baseline.as_ref(),
                query_definitions: captures.definitions.as_ref(),
                ..Default::default()
            },
            Some(WarehousePrimary::CachedStatements) => {
                ReportCompanions { object_definitions: captures.definitions.as_ref(), ..Default::default() }
            }
            Some(WarehousePrimary::QueryRuntime) => {
                ReportCompanions { query_definitions: captures.definitions.as_ref(), ..Default::default() }
            }
            Some(WarehousePrimary::MaintenanceProgress) | None => ReportCompanions::default(),
        };
        let collected = resources::engine_report_with_in(self.capture, companions, self.roster, kind)?;
        let mut text = collected.report.text().only()?;
        match asked.primary {
            Some(WarehousePrimary::QueryCompilation) => {
                if let Some(snapshot) = collected.context.source.observation.snapshot() {
                    text.push('\n');
                    text.push_str(&t!(
                        "evidence.cli.compilation.counter_bounds",
                        from = &snapshot.observed_from,
                        until = &snapshot.observed_until
                    ));
                }
                if let Some(definitions) = &collected.definition_context {
                    text.push('\n');
                    text.push_str(&t!(
                        "evidence.cli.compilation.definition_bounds",
                        from = &definitions.collected_from,
                        until = &definitions.collected_until
                    ));
                }
            }
            Some(WarehousePrimary::QueryRuntime) => {
                text.push('\n');
                text.push_str(&t!(
                    "evidence.cli.page_server_reads.runtime_bounds",
                    from = &collected.context.collected_from,
                    until = &collected.context.collected_until
                ));
                if let Some(definitions) = &collected.definition_context {
                    text.push('\n');
                    text.push_str(&t!(
                        "evidence.cli.page_server_reads.definition_bounds",
                        from = &definitions.collected_from,
                        until = &definitions.collected_until
                    ));
                }
            }
            _ => {}
        }
        match kind.archive() {
            Archive::Original(_) => self.output.emit(
                &CollectedEngineReport {
                    context: collected.context,
                    activity_context: collected.activity_context,
                    baseline_context: collected.baseline_context,
                    definition_context: collected.definition_context,
                    report: SavedBody(&collected.report),
                },
                || text,
            ),
            _ => {
                let context = &collected.context;
                self.redacted_projection(
                    context,
                    |policy| {
                        let mut reply = wire::collected_section(context, collected.report.try_shown(policy)?.only()?);
                        if let Some(activity) = &collected.activity_context {
                            reply["activity_context"] = wire::collected_context(activity);
                        }
                        if let Some(baseline) = &collected.baseline_context {
                            reply["baseline_context"] = wire::collected_context(baseline);
                        }
                        if let Some(definitions) = &collected.definition_context {
                            reply["definition_context"] = wire::collected_context(definitions);
                        }
                        Ok(reply)
                    },
                    || text,
                )
            }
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
