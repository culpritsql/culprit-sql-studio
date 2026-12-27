use super::LocalCaptureReadPlan as Plan;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport;
use culprit_mssql::query_store::compilation::report::CompilationReport;
use culprit_mssql_portable::capture::MssqlDataset;

native_analyses!(
    MssqlCaptureAnalysis, MssqlSnapshotReport,
    specialized {
        PageServerReads => Plan::QueryRuntime,
        // Its rows are settings. They have a reader of their own.
        PoolSettings => Plan::Snapshot(&[Dataset::Settings]),
    },
    snapshots {
        Compilation(CompilationReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation))],
        CompletedSpills(CompletedSpillReport) => &[Dataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))],
    }
);
