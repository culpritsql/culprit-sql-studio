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

/// A section that one of the host's engines describes. The Warehouse can't see an engine, so it gets plain data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedSection {
    pub name: &'static str,
    pub family: EvidenceFamily,
}

/// A report that only one engine has. The host says which ones an archive can be read as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedReport {
    pub name: &'static str,
    pub family: EvidenceFamily,
}

macro_rules! catalog {
    ($($analysis:ident => $name:literal, $read:expr;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Analysis {
            $($analysis,)+
            Section(ArchivedSection),
            Report(ArchivedReport),
        }

        impl Analysis {
            /// All but the sections, which only the host knows.
            pub const OWN: &[Self] = &[$(Self::$analysis),+];

            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$analysis => $name,)+
                    Self::Section(section) => section.name,
                    Self::Report(report) => report.name,
                }
            }

            pub(super) const fn read(self) -> ArchiveRead {
                match self {
                    $(Self::$analysis => $read,)+
                    Self::Section(section) => Originals(section.family),
                    Self::Report(report) => Scoped(report.family),
                }
            }

            pub const fn admission(self) -> Admission {
                self.read().admission()
            }

            pub fn families(self) -> Vec<EvidenceFamily> {
                self.read().families().to_vec()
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
    CounterRatios => "counter-ratios", Originals(EvidenceFamily::OperationalSamples);
    PerformanceCounters => "performance-counters", Scoped(EvidenceFamily::OperationalSamples);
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
    BackupHistory => "backup-history", Originals(EvidenceFamily::OperationalSamples);
    Tuning => "tuning", Originals(EvidenceFamily::TuningObservations);
}

#[cfg(test)]
#[test]
fn analysis_names_are_unique_and_point_to_their_declared_families() {
    use std::collections::BTreeSet;
    let names = Analysis::OWN.iter().map(|analysis| analysis.name()).collect::<BTreeSet<_>>();
    assert_eq!(names.len(), Analysis::OWN.len());
    for entry in Analysis::OWN {
        assert_eq!(entry.families().is_empty(), *entry == Analysis::SourceOverhead);
    }
    let section = ArchivedSection { name: "settings", family: EvidenceFamily::SettingObservations };
    assert_eq!(Analysis::Section(section).name(), "settings");
    assert_eq!(Analysis::Section(section).families(), &[EvidenceFamily::SettingObservations]);
    assert_eq!(Analysis::Section(section).admission(), Admission::Originals);
    assert_eq!(Analysis::RuntimeFragments.families(), &[EvidenceFamily::QueryRuntime]);
}
