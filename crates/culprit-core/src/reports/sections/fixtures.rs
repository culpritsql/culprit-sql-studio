//! Editing a fixture should go through the same header construction as a scan.
//! Tests can also corrupt an already prepared detail to exercise replay.
use super::{NativeDetail, ReportSection, SectionSet, SharedDetail};
use crate::Report;
use culprit_model::{GenericSection, JobEntryRow, JobsSection};

impl Report {
    pub fn set_generic(&mut self, values: Vec<GenericSection>) {
        self.sections.retain_mut(|section| !matches!(section, ReportSection::Generic(_)));
        self.sections.0.extend(values.into_iter().map(|value| ReportSection::Generic(Box::new(value))));
    }

    pub fn set_jobs(&mut self, value: Option<Box<JobsSection<JobEntryRow>>>) {
        self.sections.retain_mut(|section| !matches!(section, ReportSection::Jobs(_)));
        self.sections.0.extend(value.map(ReportSection::Jobs));
    }

    pub fn rebind_section_provenance(&mut self) {
        let origin = self.snapshot.section_origin().unwrap();
        for section in &mut self.sections.0 {
            let header = match section {
                ReportSection::Generic(section) => &mut section.header,
                ReportSection::Jobs(section) => &mut section.header,
                ReportSection::Shared { header, .. } | ReportSection::Native { header, .. } => header.as_mut(),
            };
            header.provenance.clone_from(&origin);
        }
    }
}

macro_rules! fixture {
    ($family:ident, $detail:ident, $kind:ident, $set:ident, $arg:ty, $convert:expr) => {
        impl Report {
            pub fn $set(&mut self, value: $arg) {
                self.sections
                    .retain_mut(|section| !matches!(section, ReportSection::$family { detail: $detail::$kind(_), .. }));
                if let Some(value) = ($convert)(value) {
                    let detail = $detail::$kind(value);
                    let origin = self.snapshot.section_origin().unwrap();
                    self.sections.insert(detail.bind(origin).unwrap()).unwrap();
                }
            }
        }
    };
}

macro_rules! mutable_fixture {
    ($family:ident, $detail:ident, $kind:ident, $get:ident, $value:ty) => {
        impl SectionSet {
            pub fn $get(&mut self) -> Option<&mut $value> {
                self.0.iter_mut().find_map(|section| match section {
                    ReportSection::$family { detail: $detail::$kind(value), .. } => Some(&mut **value),
                    _ => None,
                })
            }
        }
    };
}

fixture!(Native, NativeDetail, Cdc, set_cdc, Option<Vec<crate::reports::mssql::CdcReport>>, std::convert::identity);
fixture!(
    Native,
    NativeDetail,
    ChangeFeed,
    set_change_feed,
    Option<Vec<crate::reports::mssql::ChangeFeedReport>>,
    std::convert::identity
);
fixture!(Shared, SharedDetail, Cleanup, set_cleanup, Option<crate::CleanupReport>, |v: Option<
    crate::CleanupReport,
>| v.map(Box::new));
fixture!(
    Native,
    NativeDetail,
    CompilerAdmission,
    set_compiler_admission,
    Option<crate::CompilerAdmissionReport>,
    |v: Option<crate::CompilerAdmissionReport>| v.map(Box::new)
);
fixture!(
    Native,
    NativeDetail,
    CompletedSpills,
    set_completed_spills,
    Option<Box<crate::CompletedSpillReport>>,
    std::convert::identity
);
fixture!(
    Shared,
    SharedDetail,
    ConfiguredLogRates,
    set_configured_log_rates,
    Option<Box<crate::ConfiguredLogRateReport>>,
    std::convert::identity
);
fixture!(
    Shared,
    SharedDetail,
    ConnectionOutcomes,
    set_connection_outcomes,
    Option<Box<crate::ConnectionOutcomeReport>>,
    std::convert::identity
);
fixture!(
    Shared,
    SharedDetail,
    CounterRatios,
    set_counter_ratios,
    Option<Box<crate::CounterRatioReport>>,
    std::convert::identity
);
fixture!(Native, NativeDetail, Galera, set_galera, Option<Vec<crate::GaleraReport>>, std::convert::identity);
fixture!(Native, NativeDetail, IndexConfiguration, set_index_configuration, Vec<crate::IndexConfigurationReport>, Some);
fixture!(Shared, SharedDetail, JobHistory, set_job_history, Option<Box<crate::JobsReport>>, std::convert::identity);
fixture!(
    Shared,
    SharedDetail,
    MaintenanceProgress,
    set_maintenance_progress,
    Option<crate::MaintenanceProgressReport>,
    |v: Option<crate::MaintenanceProgressReport>| v.map(Box::new)
);
fixture!(
    Native,
    NativeDetail,
    ManagedInstanceResources,
    set_managed_instance_resources,
    Option<Box<crate::ManagedInstanceResourceReport>>,
    std::convert::identity
);
fixture!(
    Native,
    NativeDetail,
    MemoryClerks,
    set_memory_clerks,
    Option<Box<crate::MemoryClerkReport>>,
    std::convert::identity
);
fixture!(
    Native,
    NativeDetail,
    PageServerReads,
    set_page_server_reads,
    Option<Box<crate::page_server_read_report::PageServerReadReport>>,
    std::convert::identity
);
fixture!(Native, NativeDetail, PageWaits, set_page_waits, Option<crate::PageWaitReport>, |v: Option<
    crate::PageWaitReport,
>| v.map(Box::new));
fixture!(
    Native,
    NativeDetail,
    PerformanceCounters,
    set_performance_counters,
    Vec<crate::PerformanceCounterReport>,
    Some
);
fixture!(
    Native,
    NativeDetail,
    PoolSettings,
    set_pool_settings,
    Option<Box<crate::PoolSettingsReport>>,
    std::convert::identity
);
fixture!(
    Native,
    NativeDetail,
    QueryCompilation,
    set_query_compilation,
    Option<crate::CompilationReport>,
    |v: Option<crate::CompilationReport>| v.map(Box::new)
);
fixture!(
    Shared,
    SharedDetail,
    Replication,
    set_replication,
    Option<Box<crate::ReplicationReport>>,
    std::convert::identity
);
fixture!(Shared, SharedDetail, SourceAcquisitions, set_source_acquisitions, Vec<crate::HistoricalSourceOverhead>, Some);
fixture!(
    Shared,
    SharedDetail,
    StatementWork,
    set_statement_work,
    Option<Box<crate::StatementWorkReport>>,
    std::convert::identity
);
fixture!(Native, NativeDetail, Storage, set_storage, Option<Box<crate::StorageReport>>, std::convert::identity);
fixture!(
    Native,
    NativeDetail,
    TableFullText,
    set_table_full_text,
    Option<Box<crate::TableFullTextReport>>,
    std::convert::identity
);
fixture!(
    Native,
    NativeDetail,
    TableMemory,
    set_table_memory,
    Option<Vec<culprit_mssql::operations::table_memory::TableMemoryReport>>,
    std::convert::identity
);
fixture!(Native, NativeDetail, TaskSpace, set_task_space, Option<crate::TaskSpaceReport>, |v: Option<
    crate::TaskSpaceReport,
>| v.map(Box::new));
fixture!(
    Native,
    NativeDetail,
    TempdbMetadataMemory,
    set_tempdb_metadata_memory,
    Option<Box<crate::TempdbMetadataMemoryReport>>,
    std::convert::identity
);
fixture!(
    Shared,
    SharedDetail,
    WaitCounters,
    set_wait_counters,
    Option<Box<crate::WaitCounterReport>>,
    std::convert::identity
);
mutable_fixture!(Native, NativeDetail, TableFullText, table_full_text_mut, crate::TableFullTextReport);
mutable_fixture!(Native, NativeDetail, QueryCompilation, query_compilation_mut, crate::CompilationReport);
mutable_fixture!(Shared, SharedDetail, ConfiguredLogRates, configured_log_rates_mut, crate::ConfiguredLogRateReport);
mutable_fixture!(Native, NativeDetail, CompilerAdmission, compiler_admission_mut, crate::CompilerAdmissionReport);
mutable_fixture!(Shared, SharedDetail, JobHistory, job_history_mut, crate::JobsReport);
mutable_fixture!(Native, NativeDetail, PageWaits, page_waits_mut, crate::PageWaitReport);
mutable_fixture!(Native, NativeDetail, NumaNodes, numa_nodes_mut, [crate::InstanceResourceReport]);
mutable_fixture!(
    Native,
    NativeDetail,
    PerformanceCounters,
    performance_counters_mut,
    [crate::PerformanceCounterReport]
);

mutable_fixture!(Shared, SharedDetail, StatementWork, statement_work_mut, crate::StatementWorkReport);
