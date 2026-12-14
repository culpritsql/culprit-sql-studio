//! Shared report coverage for both current and reopened observations.
use culprit_check_kit::sections::DetailSection;
use culprit_model::{Result, SectionHeader};

pub fn wait_counters(
    item: &culprit_protocol::reports::wait_counter_report::WaitCounterReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section
        .measured(item.observed_rows)
        .report(crate::views::wait_counters::REPORT_TITLE, &item.title, |sources| sources.outcomes(&item.sources))
}

pub fn statement_work<Retries>(
    item: &culprit_protocol::reports::statement_work_report::StatementWorkReport<Retries>,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.report(crate::views::statement_work::REPORT_TITLE, &item.title, |sources| {
        sources.record(&item.source, item.source_state, item.source_reason.as_ref())
    })
}

pub fn maintenance_progress<Command, Wait>(
    item: &culprit_protocol::reports::maintenance_progress_report::MaintenanceProgressReport<Command, Wait>,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::views::maintenance_progress::REPORT_TITLE,
        &item.title,
        |sources| sources.record(&item.source, item.source_state, item.source_reason.as_ref()),
    )
}

pub fn replication(
    item: &culprit_protocol::reports::replication_report::ReplicationReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section
        .measured(item.observed_rows)
        .report(crate::views::replication::REPORT_TITLE, &item.title, |sources| sources.outcomes(&item.sources))
}

pub fn connection_outcomes(
    item: &culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::views::connection_outcomes::REPORT_TITLE,
        &item.title,
        |sources| sources.outcomes(&item.sources),
    )
}

pub fn cleanup(
    item: &culprit_model::cleanup_report::CleanupReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.report(crate::views::cleanup::REPORT_TITLE, &item.title, |sources| sources.outcomes(&item.sources))
}
