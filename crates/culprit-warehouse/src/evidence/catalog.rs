//! One declaration for each analysis, its original families, permitted inputs and ordered admission.
use super::{RetainedBaseline, RetainedDefinition};
use culprit_evidence::analytical::evidence::EvidenceFamily;

/// A scoped interpreter validates the original native relation before admitting its owners.
/// All other row readers admit every selected original before presentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Scoped,
    Originals,
    Metadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Input {
    Population,
    Activity,
    Baseline(RetainedBaseline),
    Blocking,
    Definitions(RetainedDefinition),
}

macro_rules! catalog {
    ($($analysis:ident => $name:literal, [$($family:ident),*], $admission:ident $(, $input:expr)*;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Analysis { $($analysis),+ }

        impl Analysis {
            pub const ALL: &[Self] = &[$(Self::$analysis),+];

            pub const fn name(self) -> &'static str {
                match self { $(Self::$analysis => $name),+ }
            }

            pub const fn required_families(self) -> &'static [EvidenceFamily] {
                match self { $(Self::$analysis => &[$(EvidenceFamily::$family),*]),+ }
            }

            pub const fn admission(self) -> Admission {
                match self { $(Self::$analysis => Admission::$admission),+ }
            }

            pub(super) const fn inputs(self) -> &'static [Input] {
                match self { $(Self::$analysis => &[$($input),*]),+ }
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

catalog! {
    IncidentHistory => "incident-history", [OperationalSamples], Scoped;
    Queries => "queries", [QueryDefinitions, PlanDefinitions, QueryRuntime, QueryWaits], Scoped, Input::Population;
    SourceOverhead => "source-overhead", [], Metadata;
    Blocking => "blocking", [ActivityObservations], Scoped;
    SessionCensus => "session-census", [ActivityObservations], Originals;
    MemoryFailures => "memory-failures", [OperationalSamples], Scoped;
    NativeFailures => "native-failures", [OperationalSamples], Scoped;
    Jobs => "jobs", [OperationalSamples], Scoped;
    RequestMemory => "request-memory", [OperationalSamples], Scoped;
    SessionMemory => "session-memory", [OperationalSamples], Scoped;
    PageWaits => "page-waits", [OperationalSamples], Scoped, Input::Activity;
    PageWaitWriters => "page-wait-writers", [OperationalSamples], Originals;
    PageTaskHolders => "page-task-holders", [OperationalSamples], Originals;
    TaskSpace => "task-space", [OperationalSamples], Scoped;
    StatementWork => "statement-work", [OperationalSamples], Scoped;
    CompletedSpills => "completed-spills", [OperationalSamples], Originals, Input::Definitions(RetainedDefinition::CachedStatement);
    PageServerReads => "page-server-reads", [QueryRuntime], Originals, Input::Definitions(RetainedDefinition::QueryStoreRuntime);
    QueryWaitFragments => "query-wait-fragments", [QueryWaits], Originals;
    RuntimeFragments => "runtime-fragments", [QueryRuntime], Originals;
    StatementGrants => "statement-grants", [OperationalSamples], Originals;
    CacheEntryMemory => "cache-entry-memory", [OperationalSamples], Originals, Input::Baseline(RetainedBaseline::CacheEntryMemory);
    RuntimeDistributions => "runtime-distributions", [OperationalSamples], Originals;
    CachedPlans => "cached-plans", [ObjectDefinitions], Scoped;
    Compilation => "compilation", [OperationalSamples], Scoped, Input::Baseline(RetainedBaseline::Compilation), Input::Definitions(RetainedDefinition::QueryStoreCompilation);
    CompilerAdmission => "compiler-admission", [OperationalSamples], Originals;
    Maintenance => "maintenance", [ActivityObservations], Originals;
    MaintenanceProgress => "maintenance-progress", [OperationalSamples], Originals;
    MaintenanceBlocking => "maintenance-blocking", [OperationalSamples], Scoped, Input::Blocking;
    CurrentRequestWork => "current-request-work", [OperationalSamples], Originals;
    Replication => "replication", [ReplicationSamples], Scoped;
    ConnectionOutcomes => "connection-outcomes", [OperationalSamples], Originals;
    ConfiguredLogRates => "configured-log-rates", [OperationalSamples], Originals;
    HyperscaleLogComponents => "hyperscale-log-components", [OperationalSamples], Originals;
    CounterRatios => "counter-ratios", [OperationalSamples], Originals;
    PerformanceCounters => "performance-counters", [OperationalSamples], Scoped;
    MemoryClerks => "memory-clerks", [OperationalSamples], Originals;
    TempdbMetadataMemory => "tempdb-metadata-memory", [OperationalSamples], Originals;
    DatabaseProperties => "database-properties", [OperationalSamples], Scoped;
    TableFullText => "table-full-text", [OperationalSamples], Originals;
    TableTemporal => "table-temporal", [OperationalSamples], Originals;
    IndexConfiguration => "index-configuration", [OperationalSamples], Originals;
    IndexedViews => "indexed-views", [OperationalSamples], Originals;
    InstanceResources => "instance-resources", [OperationalSamples], Originals;
    ManagedInstanceResources => "managed-instance-resources", [ResourceSamples], Originals;
    Storage => "storage", [OperationalSamples], Originals;
    WaitCounters => "wait-counters", [WaitCounterSamples], Scoped;
    Cleanup => "cleanup", [OperationalSamples], Originals;
    Cdc => "cdc", [OperationalSamples], Originals;
    ChangeFeed => "change-feed", [OperationalSamples], Originals;
    ColumnstoreRowgroups => "columnstore-rowgroups", [OperationalSamples], Originals;
    FullTextPopulations => "full-text-populations", [OperationalSamples], Originals;
    TableMemory => "table-memory", [OperationalSamples], Originals;
    GroupReplication => "group-replication", [OperationalSamples], Originals;
    Galera => "galera", [OperationalSamples], Originals;
    PoolSettings => "pool-settings", [SettingObservations], Originals;
    BackupHistory => "backup-history", [OperationalSamples], Originals;
    Tuning => "tuning", [TuningObservations], Originals;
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
