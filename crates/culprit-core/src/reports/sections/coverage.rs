//! Project each interpreter's measured coverage. Historical originals retain
//! independent source outcomes. Never look them up in the current snapshot.
use super::{NativeDetail, SharedDetail};
use crate::{source_id, telemetry};
use culprit_check_kit::sections::SectionCoverage;
use culprit_model::i18n::ReportText;
use culprit_model::{LocalizedText, Result, SectionHeader, SectionProvenance, SourceId, SourceOutcome, SourceState};

pub(super) struct DetailCoverage {
    title: LocalizedText,
    sources: SectionCoverage,
    observed_rows: Option<u32>,
}

impl DetailCoverage {
    fn new(title: impl Into<LocalizedText>) -> Self {
        Self { title: title.into(), sources: SectionCoverage::default(), observed_rows: None }
    }

    fn titled(title: &ReportText, saved: Option<&SectionHeader>) -> Self {
        Self::new(title.matching_localized(saved.map(|header| &header.title)).clone())
    }

    fn from_reports<T>(reports: &[T], saved: Option<&SectionHeader>, title: impl FnOnce(&T) -> &ReportText) -> Self {
        // Empty retained collections carry no original from which to claim a title or a count.
        reports.first().map_or_else(|| Self::new(LocalizedText::default()), |item| Self::titled(title(item), saved))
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
        self.sources.record_report(&SourceId::parse(source)?, state.into(), reason, saved);
        Ok(())
    }

    fn outcomes(&mut self, outcomes: &[SourceOutcome]) {
        for outcome in outcomes {
            self.sources.outcome(outcome);
        }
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
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.outcomes(&item.sources);
                Ok(coverage)
            }
            Self::CounterRatios(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(
                    saved,
                    source_id::PERFORMANCE_COUNTERS,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::StatementWork(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::NativeFailures(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, source_id::NATIVE_FAILURES, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::MaintenanceProgress(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::Replication(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.outcomes(&item.sources);
                Ok(coverage)
            }
            Self::ConnectionOutcomes(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.outcomes(&item.sources);
                Ok(coverage)
            }
            Self::ConfiguredLogRates(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(
                    saved,
                    culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::Cleanup(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.outcomes(&item.sources);
                Ok(coverage)
            }
            Self::JobHistory(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.outcomes(&item.sources);
                Ok(coverage)
            }
        }
    }
}

impl NativeDetail {
    pub(super) fn coverage(&self, saved: Option<&SectionHeader>) -> Result<DetailCoverage> {
        match self {
            Self::IndexConfiguration(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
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
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
                for item in items {
                    coverage.sources.outcome(&item.source);
                }
                Ok(coverage)
            }
            Self::NumaNodes(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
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
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::QueryWaitFragments(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::TableFullText(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(
                    saved,
                    culprit_model::coverage::sources::TABLES,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::TableTemporal(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(
                    saved,
                    culprit_model::coverage::sources::TABLES,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::InstanceResources(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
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
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.outcomes(&item.sources);
                Ok(coverage)
            }
            Self::PerformanceCounters(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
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
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(
                    saved,
                    item.native_source.as_ref().map_or(source_id::MEMORY_CLERKS, |source| source.source.as_str()),
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::TempdbMetadataMemory(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(saved, &item.native_source.source, item.source_state, None)?;
                Ok(coverage)
            }
            Self::TableMemory(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
                for item in items {
                    coverage.sources.outcome(&item.source);
                }
                Ok(coverage)
            }
            Self::GroupReplication(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
                for item in items {
                    coverage.outcomes(&item.sources);
                }
                Ok(coverage)
            }
            Self::Galera(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
                for item in items {
                    coverage.outcomes(&item.sources);
                }
                Ok(coverage)
            }
            Self::FullTextPopulations(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
                for item in items {
                    coverage.sources.outcome(&item.source);
                }
                Ok(coverage)
            }
            Self::DatabaseProperties(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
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
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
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
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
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
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.outcomes(&item.sources);
                Ok(coverage)
            }
            Self::PageServerReads(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(saved, &item.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::MemoryFailures(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, source_id::MEMORY_FAILURES, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::RequestMemory(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(
                    saved,
                    source_id::CURRENT_REQUEST_MEMORY,
                    item.source_state,
                    item.source_reason.as_ref(),
                )?;
                Ok(coverage)
            }
            Self::SessionMemory(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, source_id::SESSION_MEMORY, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::PageWaits(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, source_id::PAGE_WAIT_TARGETS, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::TaskSpace(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, source_id::TASK_SPACE, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::QueryCompilation(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, source_id::QUERY_COMPILATION, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::CompilerAdmission(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved);
                coverage.record(saved, source_id::COMPILATION_QUEUE, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::HyperscaleLogComponents(item) => {
                let mut coverage = DetailCoverage::titled(&item.title, saved).measured(item.observed_rows);
                coverage.record(saved, &item.native_source.source, item.source_state, item.source_reason.as_ref())?;
                Ok(coverage)
            }
            Self::Cdc(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
                for item in items {
                    for source in &item.sources {
                        coverage.record(saved, &source.source, source.state, None)?;
                    }
                }
                Ok(coverage)
            }
            Self::ChangeFeed(items) => {
                let mut coverage = DetailCoverage::from_reports(items, saved, |item| &item.title);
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
