//! Project each interpreter's measured coverage. Historical originals retain
//! independent source outcomes. Never look them up in the current snapshot.
use super::{NativeDetail, SharedDetail};
use crate::{source_id, telemetry};
use culprit_check_kit::sections::{SectionCoverage, SectionTitle};
use culprit_model::i18n::ReportText;
use culprit_model::{
    EngineRefusal, LocalizedText, Result, SectionHeader, SectionProvenance, SourceId, SourceOutcome, SourceState,
};

pub(super) struct DetailCoverage {
    title: LocalizedText,
    sources: SectionCoverage,
    observed_rows: Option<u32>,
}

impl DetailCoverage {
    fn new(title: impl Into<LocalizedText>) -> Self {
        Self { title: title.into(), sources: SectionCoverage::default(), observed_rows: None }
    }

    fn titled(title: &ReportText, declared: SectionTitle, saved: Option<&SectionHeader>) -> Result<Self> {
        let title = declared.checked(title, saved.map(|header| &header.title)).ok_or(EngineRefusal::InvalidSource)?;
        Ok(Self::new(title.clone()))
    }

    fn from_reports<T>(
        reports: &[T],
        declared: SectionTitle,
        saved: Option<&SectionHeader>,
        title: impl Fn(&T) -> &ReportText,
    ) -> Result<Self> {
        // Empty retained collections carry no original from which to claim a title or a count.
        let Some((first, rest)) = reports.split_first() else {
            return Ok(Self::new(LocalizedText::default()));
        };
        let coverage = Self::titled(title(first), declared, saved)?;
        // One recorded heading covers the whole group. Replayed bodies carry display strings.
        for report in rest {
            declared.checked(title(report), Some(&coverage.title)).ok_or(EngineRefusal::InvalidSource)?;
        }
        Ok(coverage)
    }

    fn measured(mut self, count: u32) -> Self {
        self.observed_rows = Some(count);
        self
    }

    fn record(
        &mut self,
        saved: Option<&SectionHeader>,
        source: &str,
        state: impl Into<Option<SourceState>>,
        reason: Option<&ReportText>,
    ) -> Result<()> {
        if reason.is_some_and(|text| !text.localized().source_matches_text()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        self.sources.record_report(&SourceId::parse(source)?, state.into(), reason, saved);
        Ok(())
    }

    fn outcome(&mut self, outcome: &SourceOutcome) -> Result<()> {
        if outcome.reason.as_ref().is_some_and(|reason| !reason.source_matches_text()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        self.sources.outcome(outcome);
        Ok(())
    }

    fn outcomes(&mut self, outcomes: &[SourceOutcome]) -> Result<()> {
        outcomes.iter().try_for_each(|outcome| self.outcome(outcome))
    }

    pub(super) fn header(self, id: &str, origin: SectionProvenance) -> SectionHeader {
        self.sources.header(id, self.title, origin, self.observed_rows, Vec::new())
    }
}

impl SharedDetail {
    pub(super) fn coverage(&self, saved: Option<&SectionHeader>) -> Result<DetailCoverage> {
        match self {
            Self::SourceAcquisitions(_) => {
                Ok(DetailCoverage::new(culprit_model::message!("view.source_overhead.title")))
            }
            Self::ProviderAcquisition(_) => {
                Ok(DetailCoverage::new(culprit_model::message!("view.provider_acquisition.title")))
            }
            Self::WaitCounters(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_checks::views::wait_counters::REPORT_TITLE, saved)?
                        .measured(item.observed_rows);
                coverage.outcomes(&item.sources)?;
                Ok(coverage)
            }
            Self::CounterRatios(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::resources::performance::ratios::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(
                    saved,
                    source_id::PERFORMANCE_COUNTERS,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::StatementWork(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_checks::views::statement_work::REPORT_TITLE, saved)?;
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::NativeFailures(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_checks::views::retained_failures::REPORT_TITLE, saved)?;
                coverage.record(saved, source_id::NATIVE_FAILURES, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::MaintenanceProgress(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_checks::views::maintenance_progress::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::Replication(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_checks::views::replication::REPORT_TITLE, saved)?
                        .measured(item.observed_rows);
                coverage.outcomes(&item.sources)?;
                Ok(coverage)
            }
            Self::ConnectionOutcomes(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_checks::views::connection_outcomes::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.outcomes(&item.sources)?;
                Ok(coverage)
            }
            Self::ConfiguredLogRates(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_mssql::configured_log_rates::REPORT_TITLE, saved)?
                        .measured(item.observed_rows);
                coverage.record(
                    saved,
                    culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::Cleanup(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_checks::views::cleanup::REPORT_TITLE, saved)?;
                coverage.outcomes(&item.sources)?;
                Ok(coverage)
            }
            Self::JobHistory(item) => {
                let owner = crate::engines::native_spec_for_id(&item.context.target.engine());
                let declaration = owner.jobs_declaration().ok_or(EngineRefusal::InvalidSource)?;
                let title = declaration
                    .checked_title(
                        &item.title,
                        saved.map(|header| &header.title),
                        |source| item.sources.iter().find(|row| row.source.as_str() == source).map(|row| row.state),
                        item.entries.iter().map(|entry| &entry.row.source),
                        item.entries_limited,
                    )
                    .ok_or(EngineRefusal::InvalidSource)?;
                let mut coverage = DetailCoverage::new(title.clone()).measured(item.observed_rows);
                coverage.outcomes(&item.sources)?;
                Ok(coverage)
            }
        }
    }
}

impl NativeDetail {
    pub(super) fn coverage(&self, saved: Option<&SectionHeader>) -> Result<DetailCoverage> {
        match self {
            Self::IndexConfiguration(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mssql::catalog::indexes::configuration_report::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    let source = match item.dataset {
                        Some(telemetry::SnapshotDataset::Tables) => culprit_model::coverage::sources::TABLES,
                        Some(telemetry::SnapshotDataset::Indexes) => culprit_model::coverage::sources::INDEXES,
                        _ => continue,
                    };
                    coverage.record(saved, source, item.source_state, item.source_reason.as_ref())?;
                }
                Ok(coverage)
            }
            Self::IndexedViews(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mssql::catalog::indexes::indexed_views_report::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    coverage.outcome(&item.source)?;
                }
                Ok(coverage)
            }
            Self::NumaNodes(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mssql::resources::instance::report::numa_nodes::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    if let Some(nodes) = &item.numa_nodes {
                        for population in &nodes.populations {
                            coverage.record(saved, &population.native_source.source, population.source_state, None)?;
                        }
                    } else {
                        coverage.record(
                            saved,
                            culprit_mssql::resources::numa_nodes::MSSQL_NUMA_NODES_SOURCE,
                            item.source_state,
                            None,
                        )?;
                    }
                }
                Ok(coverage)
            }
            Self::RuntimeFragments(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::query_store::runtime_fragments::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::QueryWaitFragments(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::query_store::wait_fragments::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::TableFullText(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::catalog::tables::full_text_report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(
                    saved,
                    culprit_model::coverage::sources::TABLES,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::TableTemporal(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::catalog::tables::temporal_report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(
                    saved,
                    culprit_model::coverage::sources::TABLES,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::InstanceResources(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::resources::instance::report::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(
                    saved,
                    item.native_source
                        .as_ref()
                        .map_or(culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE, |source| {
                            source.source.as_str()
                        }),
                    item.source_state,
                    None,
                )?;
                Ok(coverage)
            }
            Self::Storage(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_mssql::resources::space::report::REPORT_TITLE, saved)?
                        .measured(item.observed_rows);
                coverage.outcomes(&item.sources)?;
                Ok(coverage)
            }
            Self::PerformanceCounters(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mssql::resources::performance::report::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    coverage.record(
                        saved,
                        item.native_source
                            .as_ref()
                            .map_or(source_id::PERFORMANCE_COUNTERS, |source| source.source.as_str()),
                        item.source_state,
                        item.source_reason.as_ref(),
                    )?;
                }
                Ok(coverage)
            }
            Self::MemoryClerks(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::resources::memory_clerks::report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(
                    saved,
                    item.native_source.as_ref().map_or(source_id::MEMORY_CLERKS, |source| source.source.as_str()),
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::TempdbMetadataMemory(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::resources::tempdb_metadata_memory::report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(saved, &item.native_source.source, item.source_state, None)?;
                Ok(coverage)
            }
            Self::TableMemory(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mssql::operations::table_memory::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    coverage.outcome(&item.source)?;
                }
                Ok(coverage)
            }
            Self::GroupReplication(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mysql_knowledge::replication_reports::group_replication::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    coverage.outcomes(&item.sources)?;
                }
                Ok(coverage)
            }
            Self::Galera(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mysql_knowledge::replication_reports::galera::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    coverage.outcomes(&item.sources)?;
                }
                Ok(coverage)
            }
            Self::FullTextPopulations(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mssql::operations::full_text_populations::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    coverage.outcome(&item.source)?;
                }
                Ok(coverage)
            }
            Self::DatabaseProperties(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::catalog::database_properties::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(
                    saved,
                    item.native_source
                        .as_ref()
                        .map_or(culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE, |source| {
                            source.source.as_str()
                        }),
                    item.source_state,
                    None,
                )?;
                Ok(coverage)
            }
            Self::PoolSettings(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::resources::pool::settings::report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(
                    saved,
                    item.native_source
                        .as_ref()
                        .map_or(culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE, |source| {
                            source.source.as_str()
                        }),
                    item.source_state,
                    None,
                )?;
                Ok(coverage)
            }
            Self::ManagedInstanceResources(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::resources::managed_instance::report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(
                    saved,
                    item.native_source
                        .as_ref()
                        .map_or(telemetry::MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, |source| source.source.as_str()),
                    item.source_state,
                    None,
                )?;
                Ok(coverage)
            }
            Self::CompletedSpills(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::plan_cache::runtime::spills_report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.outcomes(&item.sources)?;
                Ok(coverage)
            }
            Self::PageServerReads(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::query_store::page_server_reads::report::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::MemoryFailures(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_mssql::memory_failures::REPORT_TITLE, saved)?;
                coverage.record(saved, source_id::MEMORY_FAILURES, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::RequestMemory(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::request_work::memory::report::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(
                    saved,
                    source_id::CURRENT_REQUEST_MEMORY,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::SessionMemory(item) => {
                let mut coverage =
                    DetailCoverage::titled(&item.title, culprit_mysql_knowledge::session_memory::REPORT_TITLE, saved)?;
                coverage.record(saved, source_id::SESSION_MEMORY, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::PageWaits(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::request_work::page_waits::report::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(saved, source_id::PAGE_WAIT_TARGETS, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::TaskSpace(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::request_work::task_space::report::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(saved, source_id::TASK_SPACE, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::QueryCompilation(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::query_store::compilation::report::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(saved, source_id::QUERY_COMPILATION, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::CompilerAdmission(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::request_work::compiler::report::REPORT_TITLE,
                    saved,
                )?;
                coverage.record(saved, source_id::COMPILATION_QUEUE, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::HyperscaleLogComponents(item) => {
                let mut coverage = DetailCoverage::titled(
                    &item.title,
                    culprit_mssql::resources::hyperscale_log_components::REPORT_TITLE,
                    saved,
                )?
                .measured(item.observed_rows);
                coverage.record(saved, &item.native_source.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::Cdc(items) => {
                let mut coverage =
                    DetailCoverage::from_reports(items, culprit_mssql::operations::cdc::REPORT_TITLE, saved, |item| {
                        &item.title
                    })?;
                for item in items {
                    for source in &item.sources {
                        coverage.record(saved, &source.source, source.state, None)?;
                    }
                }
                Ok(coverage)
            }
            Self::ChangeFeed(items) => {
                let mut coverage = DetailCoverage::from_reports(
                    items,
                    culprit_mssql::operations::change_feed::REPORT_TITLE,
                    saved,
                    |item| &item.title,
                )?;
                for item in items {
                    for source in &item.sources {
                        coverage.record(saved, &source.source, source.state, None)?;
                    }
                }
                Ok(coverage)
            }
        }
    }
}
