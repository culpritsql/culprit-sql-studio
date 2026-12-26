use super::LocalCaptureReadPlan as Plan;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql::labelled::labelled;
use culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport;
use culprit_mssql::{
    query_store::compilation::report::CompilationReport, resources::instance::report::InstanceResourceReport,
};
use culprit_mssql_portable::capture::{LabelledSection, MssqlDataset};

use std::sync::LazyLock;

/// The one kind of saved capture that holds a section's rows.
pub(crate) fn section_datasets(section: LabelledSection) -> &'static [Dataset] {
    static DATASETS: LazyLock<Vec<(LabelledSection, Dataset)>> = LazyLock::new(|| {
        let bound = |section| labelled(section).dataset.try_map_native(|native| Some(NativeDataset::Mssql(native)));
        LabelledSection::ALL.iter().filter_map(|&section| Some((section, bound(section)?))).collect()
    });
    DATASETS.iter().find(|(known, _)| *known == section).map_or(&[], |(_, dataset)| std::slice::from_ref(dataset))
}

native_analyses!(
    MssqlCaptureAnalysis, MssqlSnapshotReport,
    sections Section(LabelledSection) => section_datasets, crate::analysis::labelled::explain_admitted;
    specialized {
        PageServerReads => Plan::QueryRuntime,
        ManagedInstanceResources => Plan::ResourceSamples,
        WaitCounters => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))]),
    },
    snapshots {
        InstanceResources(InstanceResourceReport) => &[
                Dataset::Operational,
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes)),
                Dataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
            ],
        Compilation(CompilationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation))],
        RequestMemory(MemoryParticipantsReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory))],
        CompletedSpills(CompletedSpillReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))],
    }
);
