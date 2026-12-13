//! Stored sections are a closed union. A missing section and a section
//! whose source observed no rows are different observations.
#[cfg(test)]
export_bindings!(SectionSet, ReportSection,);

use crate::SnapshotDraft;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_model::{GenericSection, JobEntryRow, JobsSection, Result, SectionHeader, SectionProvenance, UtcInstant};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod coverage;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Default, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
pub struct SectionSet(Vec<ReportSection>);

#[derive(Clone, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ReportSection {
    Generic(Box<GenericSection>),
    Jobs(Box<JobsSection<JobEntryRow>>),
    Shared { header: Box<SectionHeader>, detail: SharedDetail },
    Native { header: Box<SectionHeader>, detail: NativeDetail },
}

impl ReportSection {
    pub fn header(&self) -> &SectionHeader {
        match self {
            Self::Generic(section) => &section.header,
            Self::Jobs(section) => &section.header,
            Self::Shared { header, .. } | Self::Native { header, .. } => header,
        }
    }

    fn matches_declaration(&self) -> bool {
        let header = self.header();
        let id = header.id.as_str();
        if id.trim().is_empty() || id != self.declared_id() {
            return false;
        }
        let coverage = match self {
            Self::Generic(_) => {
                return id != culprit_check_kit::sections::JOBS_SECTION_ID
                    && !SharedDetail::declares(id)
                    && !NativeDetail::declares(id);
            }
            Self::Jobs(section) => {
                if !header.limitations.iter().all(culprit_model::LocalizedText::source_matches_text)
                    || !header.unavailable_reasons.iter().all(|reason| reason.message.source_matches_text())
                {
                    return false;
                }
                let owner = crate::engines::native_spec_for_id(&header.provenance.engine);
                let Some(declaration) = owner.jobs_declaration() else { return false };
                return declaration
                    .checked_title(
                        &culprit_model::i18n::ReportText::from(&header.title),
                        Some(&header.title),
                        |source| {
                            header.sources.iter().find(|row| row.source.as_str() == source).and_then(|row| row.state)
                        },
                        section.rows.iter().map(|row| &row.source),
                        header.observed_rows.is_some_and(|count| count as usize > section.rows.len()),
                    )
                    .is_some();
            }
            Self::Shared { detail, .. } => detail.coverage(Some(header)),
            Self::Native { detail, .. } => detail.coverage(Some(header)),
        };
        coverage.is_ok_and(|facts| facts.header(id, header.provenance.clone()) == *header)
    }

    fn declared_id(&self) -> &str {
        match self {
            Self::Generic(section) => &section.header.id,
            Self::Jobs(_) => culprit_check_kit::sections::JOBS_SECTION_ID,
            Self::Shared { detail, .. } => detail.id(),
            Self::Native { detail, .. } => detail.id(),
        }
    }
}

impl SnapshotDraft {
    /// Common provenance for sections contributed to this scan.
    pub fn section_origin(&self) -> Result<SectionProvenance> {
        Ok(SectionProvenance {
            engine: self.server.engine.clone(),
            scan_id: Some(self.id.clone()),
            database: self.identity.clone(),
            taken_at: UtcInstant::parse(&self.taken_at)?,
        })
    }
}

impl SectionSet {
    pub(crate) fn collect(sections: impl IntoIterator<Item = Result<ReportSection>>) -> Result<Self> {
        let mut prepared = Self::default();
        for section in sections {
            prepared.insert(section?)?;
        }
        Ok(prepared)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ReportSection> {
        self.0.iter()
    }

    pub fn retain_mut(&mut self, keep: impl FnMut(&mut ReportSection) -> bool) {
        self.0.retain_mut(keep);
    }

    pub fn generic(&self) -> impl Iterator<Item = &GenericSection> {
        self.iter().filter_map(|section| match section {
            ReportSection::Generic(value) => Some(value.as_ref()),
            _ => None,
        })
    }

    pub fn jobs(&self) -> Option<&JobsSection<JobEntryRow>> {
        self.iter().find_map(|section| match section {
            ReportSection::Jobs(value) => Some(value.as_ref()),
            _ => None,
        })
    }

    pub fn section(&self, id: &str) -> Option<&GenericSection> {
        self.generic().find(|section| section.header.id == id)
    }

    /// The pipeline can receive the same contribution through a native step
    /// and a plug-in. Only an exact duplicate may be coalesced.
    pub(crate) fn contribute(&mut self, value: GenericSection) -> Result<()> {
        if let Some(existing) = self.0.iter().find(|item| item.declared_id() == value.header.id) {
            if matches!(existing, ReportSection::Generic(section) if **section == value) {
                return Ok(());
            }
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        self.insert(ReportSection::Generic(Box::new(value)))
    }

    /// Admit a contribution only if its declaration, coverage and identifier agree.
    pub fn insert(&mut self, section: ReportSection) -> Result<()> {
        if !section.matches_declaration() || self.iter().any(|existing| existing.declared_id() == section.declared_id())
        {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        self.0.push(section);
        Ok(())
    }

    pub(crate) fn is_bound_to(&self, snapshot: &SnapshotDraft) -> bool {
        let mut ids = std::collections::BTreeSet::new();
        self.0.iter().all(|section| {
            let header = section.header();
            let origin = &header.provenance;
            section.matches_declaration()
                && ids.insert(&header.id)
                && origin.engine == snapshot.server.engine
                && origin.scan_id.as_deref() == Some(snapshot.id.as_str())
                && origin.taken_at.as_str() == snapshot.taken_at
                && origin.database == snapshot.identity
                && (header.id != culprit_mssql::suspect_pages::SOURCE
                    || snapshot.server.engine == culprit_portable_roster::engine_ids::MSSQL)
        })
    }
}

// Declare each wire tag, payload cardinality and borrowing accessor together.
// Collection payloads keep the order of the separately qualified originals.
macro_rules! detail_accessor {
    ($family:ident, $detail:ident, $kind:ident, $name:ident, Box, $body:ty) => {
        pub fn $name(&self) -> Option<&$body> {
            self.iter().find_map(|section| match section {
                ReportSection::$family { detail: $detail::$kind(value), .. } => Some(value.as_ref()),
                _ => None,
            })
        }
    };
    ($family:ident, $detail:ident, $kind:ident, $name:ident, Vec, $body:ty) => {
        pub fn $name(&self) -> Option<&[$body]> {
            self.iter().find_map(|section| match section {
                ReportSection::$family { detail: $detail::$kind(values), .. } => Some(values.as_slice()),
                _ => None,
            })
        }
    };
}

macro_rules! details {
    ($family:ident, $detail:ident { $( $name:ident => $kind:ident($container:ident<$body:ty>), )+ }) => {
        #[derive(Clone, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
        #[serde(tag = "kind", content = "body", rename_all = "snake_case", deny_unknown_fields)]
        #[ts(export)]
        pub enum $detail {
            $( $kind($container<$body>), )+
        }

        impl $detail {
            /// Serialize the payload by itself for front doors with an existing field contract.
            pub fn body(&self) -> impl Serialize + '_ {
                struct Body<'a>(&'a $detail);
                impl Serialize for Body<'_> {
                    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
                        match self.0 { $( $detail::$kind(value) => value.serialize(serializer), )+ }
                    }
                }
                Body(self)
            }

            pub fn bind(self, origin: SectionProvenance) -> Result<ReportSection> {
                let header = self.coverage(None)?.header(self.id(), origin);
                Ok(ReportSection::$family { header: Box::new(header), detail: self })
            }

            fn declares(id: &str) -> bool {
                matches!(id, $( stringify!($name) )|+)
            }

            pub fn id(&self) -> &'static str {
                match self { $( Self::$kind(_) => stringify!($name), )+ }
            }
        }

        impl SectionSet {
            $( detail_accessor!($family, $detail, $kind, $name, $container, $body); )+
        }
    };
}

details! {
    Shared, SharedDetail {
        source_acquisitions => SourceAcquisitions(Vec<crate::HistoricalSourceOverhead>),
        provider_acquisition => ProviderAcquisition(Box<crate::ProviderAcquisitionReport>),
        wait_counters => WaitCounters(Box<culprit_protocol::reports::wait_counter_report::WaitCounterReport>),
        counter_ratios => CounterRatios(Box<culprit_mssql_portable::reports::performance::CounterRatioReport>),
        statement_work => StatementWork(Box<crate::StatementWorkReport>),
        native_failures => NativeFailures(Box<crate::retained_failure_report::RetainedFailureReport>),
        maintenance_progress => MaintenanceProgress(Box<crate::MaintenanceProgressReport>),
        replication => Replication(Box<culprit_protocol::reports::replication_report::ReplicationReport>),
        connection_outcomes => ConnectionOutcomes(Box<culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport>),
        configured_log_rates => ConfiguredLogRates(Box<culprit_mssql::configured_log_rates::ConfiguredLogRateReport>),
        cleanup => Cleanup(Box<culprit_model::cleanup_report::CleanupReport>),
        job_history => JobHistory(Box<crate::JobsReport>),
    }
}

details! {
    Native, NativeDetail {
        index_configuration => IndexConfiguration(Vec<crate::IndexConfigurationReport>),
        indexed_views => IndexedViews(Vec<culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport>),
        numa_nodes => NumaNodes(Vec<culprit_mssql::resources::instance::report::InstanceResourceReport>),
        runtime_fragments => RuntimeFragments(Box<crate::query_runtime_report::QueryRuntimeFragmentReport>),
        query_wait_fragments => QueryWaitFragments(Box<crate::query_wait_report::QueryWaitFragmentReport>),
        table_full_text => TableFullText(Box<culprit_mssql_portable::reports::catalog::TableFullTextReport>),
        table_temporal => TableTemporal(Box<culprit_mssql_portable::reports::catalog::TableTemporalReport>),
        instance_resources => InstanceResources(Box<culprit_mssql::resources::instance::report::InstanceResourceReport>),
        storage => Storage(Box<culprit_mssql::resources::space::report::StorageReport>),
        performance_counters => PerformanceCounters(Vec<culprit_mssql::resources::performance::report::PerformanceCounterReport>),
        memory_clerks => MemoryClerks(Box<culprit_mssql::resources::memory_clerks::report::MemoryClerkReport>),
        tempdb_metadata_memory => TempdbMetadataMemory(Box<culprit_mssql::resources::tempdb_metadata_memory::report::TempdbMetadataMemoryReport>),
        table_memory => TableMemory(Vec<culprit_mssql::operations::table_memory::TableMemoryReport>),
        group_replication => GroupReplication(Vec<culprit_mysql_knowledge::replication_reports::group_replication::GroupReplicationReport>),
        galera => Galera(Vec<culprit_mysql_knowledge::replication_reports::galera::GaleraReport>),
        full_text_populations => FullTextPopulations(Vec<culprit_mssql::operations::full_text_populations::FullTextPopulationReport>),
        database_properties => DatabaseProperties(Box<culprit_mssql::catalog::database_properties::DatabasePropertiesReport>),
        pool_settings => PoolSettings(Box<culprit_mssql::resources::pool::settings::report::PoolSettingsReport>),
        managed_instance_resources => ManagedInstanceResources(Box<culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport>),
        completed_spills => CompletedSpills(Box<culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport>),
        page_server_reads => PageServerReads(Box<crate::page_server_read_report::PageServerReadReport>),
        memory_failures => MemoryFailures(Box<crate::retained_failure_report::RetainedFailureReport>),
        request_memory => RequestMemory(Box<MemoryParticipantsReport>),
        session_memory => SessionMemory(Box<MemoryParticipantsReport>),
        page_waits => PageWaits(Box<culprit_mssql::request_work::page_waits::report::PageWaitReport>),
        task_space => TaskSpace(Box<culprit_mssql_portable::reports::task_space::TaskSpaceReport>),
        query_compilation => QueryCompilation(Box<culprit_mssql::query_store::compilation::report::CompilationReport>),
        compiler_admission => CompilerAdmission(Box<culprit_mssql_portable::reports::admission::CompilerAdmissionReport>),
        hyperscale_log_components => HyperscaleLogComponents(Box<culprit_mssql::resources::hyperscale_log_components::HyperscaleLogComponentReport>),
        cdc => Cdc(Vec<culprit_mssql::operations::cdc::CdcReport>),
        change_feed => ChangeFeed(Vec<culprit_mssql::operations::change_feed::ChangeFeedReport>),
    }
}
