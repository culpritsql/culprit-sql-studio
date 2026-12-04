//! One analysis name and one declaration of its required original evidence families.
use culprit_evidence::analytical::evidence::EvidenceFamily;

macro_rules! catalog {
    ($($analysis:ident => $name:literal, [$($family:ident),*];)+) => {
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
    IncidentHistory => "incident-history", [OperationalSamples];
    Queries => "queries", [QueryDefinitions, PlanDefinitions, QueryRuntime, QueryWaits];
    SourceOverhead => "source-overhead", [];
    Blocking => "blocking", [ActivityObservations];
    SessionCensus => "session-census", [ActivityObservations];
    MemoryFailures => "memory-failures", [OperationalSamples];
    NativeFailures => "native-failures", [OperationalSamples];
    Jobs => "jobs", [OperationalSamples];
    RequestMemory => "request-memory", [OperationalSamples];
    SessionMemory => "session-memory", [OperationalSamples];
    PageWaits => "page-waits", [OperationalSamples];
    PageWaitWriters => "page-wait-writers", [OperationalSamples];
    PageTaskHolders => "page-task-holders", [OperationalSamples];
    TaskSpace => "task-space", [OperationalSamples];
    StatementWork => "statement-work", [OperationalSamples];
    CompletedSpills => "completed-spills", [OperationalSamples];
    PageServerReads => "page-server-reads", [QueryRuntime];
    QueryWaitFragments => "query-wait-fragments", [QueryWaits];
    RuntimeFragments => "runtime-fragments", [QueryRuntime];
    StatementGrants => "statement-grants", [OperationalSamples];
    CacheEntryMemory => "cache-entry-memory", [OperationalSamples];
    RuntimeDistributions => "runtime-distributions", [OperationalSamples];
    CachedPlans => "cached-plans", [ObjectDefinitions];
    Compilation => "compilation", [OperationalSamples];
    CompilerAdmission => "compiler-admission", [OperationalSamples];
    Maintenance => "maintenance", [ActivityObservations];
    MaintenanceProgress => "maintenance-progress", [OperationalSamples];
    MaintenanceBlocking => "maintenance-blocking", [OperationalSamples];
    CurrentRequestWork => "current-request-work", [OperationalSamples];
    Replication => "replication", [ReplicationSamples];
    ConnectionOutcomes => "connection-outcomes", [OperationalSamples];
    ConfiguredLogRates => "configured-log-rates", [OperationalSamples];
    HyperscaleLogComponents => "hyperscale-log-components", [OperationalSamples];
    CounterRatios => "counter-ratios", [OperationalSamples];
    PerformanceCounters => "performance-counters", [OperationalSamples];
    MemoryClerks => "memory-clerks", [OperationalSamples];
    TempdbMetadataMemory => "tempdb-metadata-memory", [OperationalSamples];
    DatabaseProperties => "database-properties", [OperationalSamples];
    TableFullText => "table-full-text", [OperationalSamples];
    TableTemporal => "table-temporal", [OperationalSamples];
    IndexConfiguration => "index-configuration", [OperationalSamples];
    IndexedViews => "indexed-views", [OperationalSamples];
    InstanceResources => "instance-resources", [OperationalSamples];
    ManagedInstanceResources => "managed-instance-resources", [ResourceSamples];
    Storage => "storage", [OperationalSamples];
    WaitCounters => "wait-counters", [WaitCounterSamples];
    Cleanup => "cleanup", [OperationalSamples];
    Cdc => "cdc", [OperationalSamples];
    ChangeFeed => "change-feed", [OperationalSamples];
    ColumnstoreRowgroups => "columnstore-rowgroups", [OperationalSamples];
    FullTextPopulations => "full-text-populations", [OperationalSamples];
    TableMemory => "table-memory", [OperationalSamples];
    GroupReplication => "group-replication", [OperationalSamples];
    Galera => "galera", [OperationalSamples];
    PoolSettings => "pool-settings", [SettingObservations];
    BackupHistory => "backup-history", [OperationalSamples];
    Tuning => "tuning", [TuningObservations];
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
