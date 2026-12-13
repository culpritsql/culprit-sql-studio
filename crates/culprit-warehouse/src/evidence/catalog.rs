//! One declaration for each analysis, its original families, permitted inputs and ordered admission.
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_protocol::WarehousePrimary;

/// A scoped interpreter validates the original native relation before admitting its owners.
/// All other row readers admit every selected original before presentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Scoped,
    Originals,
    Metadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ArchiveRead {
    Metadata,
    QueryHistory,
    Scoped(EvidenceFamily),
    Originals(EvidenceFamily),
    Related(WarehousePrimary),
}

impl ArchiveRead {
    pub(super) const fn families(&self) -> &[EvidenceFamily] {
        match self {
            Self::Metadata => &[],
            Self::QueryHistory => &[
                EvidenceFamily::QueryDefinitions,
                EvidenceFamily::PlanDefinitions,
                EvidenceFamily::QueryRuntime,
                EvidenceFamily::QueryWaits,
            ],
            Self::Scoped(family) | Self::Originals(family) => std::slice::from_ref(family),
            Self::Related(WarehousePrimary::QueryRuntime) => &[EvidenceFamily::QueryRuntime],
            Self::Related(
                WarehousePrimary::PageWaits
                | WarehousePrimary::MaintenanceProgress
                | WarehousePrimary::QueryCompilation
                | WarehousePrimary::CacheEntryMemory
                | WarehousePrimary::CachedStatements,
            ) => &[EvidenceFamily::OperationalSamples],
        }
    }

    const fn admission(self) -> Admission {
        match self {
            Self::Metadata => Admission::Metadata,
            Self::QueryHistory
            | Self::Scoped(_)
            | Self::Related(
                WarehousePrimary::PageWaits
                | WarehousePrimary::MaintenanceProgress
                | WarehousePrimary::QueryCompilation,
            ) => Admission::Scoped,
            Self::Originals(_)
            | Self::Related(
                WarehousePrimary::QueryRuntime
                | WarehousePrimary::CacheEntryMemory
                | WarehousePrimary::CachedStatements,
            ) => Admission::Originals,
        }
    }
}

macro_rules! catalog {
    ($($analysis:ident => $name:literal, $read:expr;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Analysis { $($analysis),+ }

        impl Analysis {
            pub const ALL: &[Self] = &[$(Self::$analysis),+];

            pub const fn name(self) -> &'static str {
                match self { $(Self::$analysis => $name),+ }
            }

            pub(super) const fn read(self) -> &'static ArchiveRead {
                match self { $(Self::$analysis => &$read),+ }
            }

            pub const fn required_families(self) -> &'static [EvidenceFamily] {
                self.read().families()
            }

            pub const fn admission(self) -> Admission {
                self.read().admission()
            }

            pub fn families(self) -> Vec<EvidenceFamily> {
                self.required_families().to_vec()
            }

            pub fn named(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|analysis| analysis.name() == name)
            }
        }
    };
}

use ArchiveRead::{Metadata, Originals, QueryHistory, Related, Scoped};

catalog! {
    IncidentHistory => "incident-history", Scoped(EvidenceFamily::OperationalSamples);
    Queries => "queries", QueryHistory;
    SourceOverhead => "source-overhead", Metadata;
    Blocking => "blocking", Scoped(EvidenceFamily::ActivityObservations);
    SessionCensus => "session-census", Originals(EvidenceFamily::ActivityObservations);
    MemoryFailures => "memory-failures", Scoped(EvidenceFamily::OperationalSamples);
    NativeFailures => "native-failures", Scoped(EvidenceFamily::OperationalSamples);
    Jobs => "jobs", Scoped(EvidenceFamily::OperationalSamples);
    RequestMemory => "request-memory", Scoped(EvidenceFamily::OperationalSamples);
    SessionMemory => "session-memory", Scoped(EvidenceFamily::OperationalSamples);
    PageWaits => "page-waits", Related(WarehousePrimary::PageWaits);
    PageWaitWriters => "page-wait-writers", Originals(EvidenceFamily::OperationalSamples);
    PageTaskHolders => "page-task-holders", Originals(EvidenceFamily::OperationalSamples);
    TaskSpace => "task-space", Scoped(EvidenceFamily::OperationalSamples);
    StatementWork => "statement-work", Scoped(EvidenceFamily::OperationalSamples);
    CompletedSpills => "completed-spills", Related(WarehousePrimary::CachedStatements);
    PageServerReads => "page-server-reads", Related(WarehousePrimary::QueryRuntime);
    QueryWaitFragments => "query-wait-fragments", Originals(EvidenceFamily::QueryWaits);
    RuntimeFragments => "runtime-fragments", Originals(EvidenceFamily::QueryRuntime);
    StatementGrants => "statement-grants", Originals(EvidenceFamily::OperationalSamples);
    CacheEntryMemory => "cache-entry-memory", Related(WarehousePrimary::CacheEntryMemory);
    RuntimeDistributions => "runtime-distributions", Originals(EvidenceFamily::OperationalSamples);
    CachedPlans => "cached-plans", Scoped(EvidenceFamily::ObjectDefinitions);
    Compilation => "compilation", Related(WarehousePrimary::QueryCompilation);
    CompilerAdmission => "compiler-admission", Originals(EvidenceFamily::OperationalSamples);
    Maintenance => "maintenance", Originals(EvidenceFamily::ActivityObservations);
    MaintenanceProgress => "maintenance-progress", Originals(EvidenceFamily::OperationalSamples);
    MaintenanceBlocking => "maintenance-blocking", Related(WarehousePrimary::MaintenanceProgress);
    CurrentRequestWork => "current-request-work", Originals(EvidenceFamily::OperationalSamples);
    Replication => "replication", Scoped(EvidenceFamily::ReplicationSamples);
    ConnectionOutcomes => "connection-outcomes", Originals(EvidenceFamily::OperationalSamples);
    ConfiguredLogRates => "configured-log-rates", Originals(EvidenceFamily::OperationalSamples);
    HyperscaleLogComponents => "hyperscale-log-components", Originals(EvidenceFamily::OperationalSamples);
    CounterRatios => "counter-ratios", Originals(EvidenceFamily::OperationalSamples);
    PerformanceCounters => "performance-counters", Scoped(EvidenceFamily::OperationalSamples);
    MemoryClerks => "memory-clerks", Originals(EvidenceFamily::OperationalSamples);
    TempdbMetadataMemory => "tempdb-metadata-memory", Originals(EvidenceFamily::OperationalSamples);
    DatabaseProperties => "database-properties", Scoped(EvidenceFamily::OperationalSamples);
    TableFullText => "table-full-text", Originals(EvidenceFamily::OperationalSamples);
    TableTemporal => "table-temporal", Originals(EvidenceFamily::OperationalSamples);
    IndexConfiguration => "index-configuration", Originals(EvidenceFamily::OperationalSamples);
    IndexedViews => "indexed-views", Originals(EvidenceFamily::OperationalSamples);
    InstanceResources => "instance-resources", Originals(EvidenceFamily::OperationalSamples);
    ManagedInstanceResources => "managed-instance-resources", Originals(EvidenceFamily::ResourceSamples);
    Storage => "storage", Originals(EvidenceFamily::OperationalSamples);
    WaitCounters => "wait-counters", Scoped(EvidenceFamily::WaitCounterSamples);
    Cleanup => "cleanup", Originals(EvidenceFamily::OperationalSamples);
    Cdc => "cdc", Originals(EvidenceFamily::OperationalSamples);
    ChangeFeed => "change-feed", Originals(EvidenceFamily::OperationalSamples);
    ColumnstoreRowgroups => "columnstore-rowgroups", Originals(EvidenceFamily::OperationalSamples);
    FullTextPopulations => "full-text-populations", Originals(EvidenceFamily::OperationalSamples);
    TableMemory => "table-memory", Originals(EvidenceFamily::OperationalSamples);
    GroupReplication => "group-replication", Originals(EvidenceFamily::OperationalSamples);
    Galera => "galera", Originals(EvidenceFamily::OperationalSamples);
    PoolSettings => "pool-settings", Originals(EvidenceFamily::SettingObservations);
    BackupHistory => "backup-history", Originals(EvidenceFamily::OperationalSamples);
    Tuning => "tuning", Originals(EvidenceFamily::TuningObservations);
}

#[cfg(test)]
#[test]
fn analysis_names_are_unique_and_point_to_their_declared_families() {
    use std::collections::BTreeSet;
    let names = Analysis::ALL.iter().map(|analysis| analysis.name()).collect::<BTreeSet<_>>();
    assert_eq!(names.len(), Analysis::ALL.len());
    for name in names {
        let entry = Analysis::named(name).unwrap();
        assert_eq!(entry.name(), name);
        assert_eq!(entry.families().is_empty(), entry == Analysis::SourceOverhead);
    }
    assert_eq!(Analysis::named("backup-history"), Some(Analysis::BackupHistory));
    assert_eq!(Analysis::RuntimeFragments.families(), &[EvidenceFamily::QueryRuntime]);
}
