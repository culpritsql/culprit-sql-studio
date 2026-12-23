//! Stored sections are a closed union. A missing section and a section
//! whose source observed no rows are different observations.
#[cfg(test)]
export_bindings!(SectionSet, ReportSection,);

use crate::SnapshotDraft;
use culprit_check_kit::sections::{DetailSection, Reach};
use culprit_checks::views::sections as checks;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_model::{GenericSection, JobEntryRow, JobsSection, Result, SectionHeader, SectionProvenance, UtcInstant};
use culprit_mssql::report_sections as sql_server;
use culprit_mysql_knowledge::report_sections as mysql;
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
        let reconstructed = match self {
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
                let sections = crate::engines::native_spec_for_id(&header.provenance.engine).sections();
                let Some(declaration) = sections.jobs_declaration() else { return false };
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
            Self::Shared { detail, .. } => detail.header(header.provenance.clone(), Some(header)),
            Self::Native { detail, .. } => detail.header(header.provenance.clone(), Some(header)),
        };
        reconstructed.is_ok_and(|expected| expected == *header)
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

/// Whether its owner lets a labelled section leave the report. One that no owner declares, such as a plug-in's, may.
pub fn is_published(section: &GenericSection) -> bool {
    crate::engines::native_spec_for_id(&section.header.provenance.engine)
        .sections()
        .generic_sections()
        .iter()
        .all(|declared| declared.id != section.header.id || declared.reach == Reach::Published)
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

    /// The labelled sections that a terminal and an agent's answer show too.
    pub fn published(&self) -> impl Iterator<Item = &GenericSection> {
        self.generic().filter(|section| is_published(section))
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
        let sections = crate::engines::native_spec_for_id(&snapshot.server.engine).sections();
        self.0.iter().all(|section| {
            let header = section.header();
            let origin = &header.provenance;
            section.matches_declaration()
                && ids.insert(&header.id)
                && origin.engine == snapshot.server.engine
                && origin.scan_id.as_deref() == Some(snapshot.id.as_str())
                && origin.taken_at.as_str() == snapshot.taken_at
                && origin.database == snapshot.identity
                && sections.permits_generic_section(&header.id)
        })
    }
}

// Declare each wire tag, payload cardinality, coverage owner and borrowing accessor together.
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
    ($family:ident, $detail:ident { $( $name:ident => $kind:ident($container:ident<$body:ty>) via $owner:ident, )+ }) => {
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

            fn header(&self, origin: SectionProvenance, saved: Option<&SectionHeader>) -> Result<SectionHeader> {
                let section = DetailSection::new(self.id(), origin, saved);
                match self { $( Self::$kind(body) => $owner::$name(body, section), )+ }
            }

            pub fn bind(self, origin: SectionProvenance) -> Result<ReportSection> {
                let header = self.header(origin, None)?;
                Ok(ReportSection::$family { header: Box::new(header), detail: self })
            }

            /// Every section that has a type, and so a text and a screen, of its own.
            #[cfg(test)]
            const IDS: &'static [&'static str] = &[$( stringify!($name), )+];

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
        source_acquisitions => SourceAcquisitions(Vec<crate::HistoricalSourceOverhead>) via coverage,
        provider_acquisition => ProviderAcquisition(Box<crate::ProviderAcquisitionReport>) via coverage,
        wait_counters => WaitCounters(Box<culprit_protocol::reports::wait_counter_report::WaitCounterReport>) via checks,
        statement_work => StatementWork(Box<crate::StatementWorkReport>) via checks,
        native_failures => NativeFailures(Box<crate::retained_failure_report::RetainedFailureReport>) via coverage,
        maintenance_progress => MaintenanceProgress(Box<crate::MaintenanceProgressReport>) via checks,
        replication => Replication(Box<culprit_protocol::reports::replication_report::ReplicationReport>) via checks,
        connection_outcomes => ConnectionOutcomes(Box<culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport>) via checks,
        cleanup => Cleanup(Box<culprit_model::cleanup_report::CleanupReport>) via checks,
        job_history => JobHistory(Box<crate::JobsReport>) via coverage,
    }
}

details! {
    Native, NativeDetail {
        counter_ratios => CounterRatios(Box<culprit_mssql_portable::reports::performance::CounterRatioReport>) via sql_server,
        configured_log_rates => ConfiguredLogRates(Box<culprit_mssql::configured_log_rates::ConfiguredLogRateReport>) via sql_server,
        index_configuration => IndexConfiguration(Vec<crate::IndexConfigurationReport>) via sql_server,
        indexed_views => IndexedViews(Vec<culprit_mssql::catalog::indexes::indexed_views_report::IndexedViewsReport>) via sql_server,
        numa_nodes => NumaNodes(Vec<culprit_mssql::resources::instance::report::InstanceResourceReport>) via sql_server,
        runtime_fragments => RuntimeFragments(Box<crate::query_runtime_report::QueryRuntimeFragmentReport>) via sql_server,
        query_wait_fragments => QueryWaitFragments(Box<crate::query_wait_report::QueryWaitFragmentReport>) via sql_server,
        table_full_text => TableFullText(Box<culprit_mssql_portable::reports::catalog::TableFullTextReport>) via sql_server,
        table_temporal => TableTemporal(Box<culprit_mssql_portable::reports::catalog::TableTemporalReport>) via sql_server,
        instance_resources => InstanceResources(Box<culprit_mssql::resources::instance::report::InstanceResourceReport>) via sql_server,
        storage => Storage(Box<culprit_mssql::resources::space::report::StorageReport>) via sql_server,
        performance_counters => PerformanceCounters(Vec<culprit_mssql::resources::performance::report::PerformanceCounterReport>) via sql_server,
        memory_clerks => MemoryClerks(Box<culprit_mssql::resources::memory_clerks::report::MemoryClerkReport>) via sql_server,
        tempdb_metadata_memory => TempdbMetadataMemory(Box<culprit_mssql::resources::tempdb_metadata_memory::report::TempdbMetadataMemoryReport>) via sql_server,
        table_memory => TableMemory(Vec<culprit_mssql::operations::table_memory::TableMemoryReport>) via sql_server,
        group_replication => GroupReplication(Vec<culprit_mysql_knowledge::replication_reports::group_replication::GroupReplicationReport>) via mysql,
        galera => Galera(Vec<culprit_mysql_knowledge::replication_reports::galera::GaleraReport>) via mysql,
        full_text_populations => FullTextPopulations(Vec<culprit_mssql::operations::full_text_populations::FullTextPopulationReport>) via sql_server,
        database_properties => DatabaseProperties(Box<culprit_mssql::catalog::database_properties::DatabasePropertiesReport>) via sql_server,
        pool_settings => PoolSettings(Box<culprit_mssql::resources::pool::settings::report::PoolSettingsReport>) via sql_server,
        managed_instance_resources => ManagedInstanceResources(Box<culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport>) via sql_server,
        completed_spills => CompletedSpills(Box<culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport>) via sql_server,
        page_server_reads => PageServerReads(Box<crate::page_server_read_report::PageServerReadReport>) via sql_server,
        memory_failures => MemoryFailures(Box<crate::retained_failure_report::RetainedFailureReport>) via sql_server,
        request_memory => RequestMemory(Box<MemoryParticipantsReport>) via sql_server,
        session_memory => SessionMemory(Box<MemoryParticipantsReport>) via mysql,
        page_waits => PageWaits(Box<culprit_mssql::request_work::page_waits::report::PageWaitReport>) via sql_server,
        task_space => TaskSpace(Box<culprit_mssql_portable::reports::task_space::TaskSpaceReport>) via sql_server,
        query_compilation => QueryCompilation(Box<culprit_mssql::query_store::compilation::report::CompilationReport>) via sql_server,
        compiler_admission => CompilerAdmission(Box<culprit_mssql_portable::reports::admission::CompilerAdmissionReport>) via sql_server,
        cdc => Cdc(Vec<culprit_mssql::operations::cdc::CdcReport>) via sql_server,
        change_feed => ChangeFeed(Vec<culprit_mssql::operations::change_feed::ChangeFeedReport>) via sql_server,
    }
}
