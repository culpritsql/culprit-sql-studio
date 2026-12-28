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

/// A report that only one engine has. The host says which ones an archive can be read as. The Warehouse can't see an
/// engine, so it gets plain data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedReport {
    pub name: &'static str,
    pub family: EvidenceFamily,
    pub primary: Option<WarehousePrimary>,
}

macro_rules! catalog {
    ($($analysis:ident => $name:literal, $read:expr;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Analysis {
            $($analysis,)+
            Report(ArchivedReport),
        }

        impl Analysis {
            /// All but the reports of one engine, which only the host knows.
            pub const OWN: &[Self] = &[$(Self::$analysis),+];

            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$analysis => $name,)+
                    Self::Report(report) => report.name,
                }
            }

            pub(super) const fn read(self) -> ArchiveRead {
                match self {
                    $(Self::$analysis => $read,)+
                    Self::Report(report) => match report.primary {
                        Some(primary) => Related(primary),
                        None => Scoped(report.family),
                    },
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
    NativeFailures => "native-failures", Scoped(EvidenceFamily::OperationalSamples);
    Jobs => "jobs", Scoped(EvidenceFamily::OperationalSamples);
    StatementWork => "statement-work", Scoped(EvidenceFamily::OperationalSamples);
    CachedPlans => "cached-plans", Scoped(EvidenceFamily::ObjectDefinitions);
    Maintenance => "maintenance", Originals(EvidenceFamily::ActivityObservations);
    MaintenanceProgress => "maintenance-progress", Originals(EvidenceFamily::OperationalSamples);
    MaintenanceBlocking => "maintenance-blocking", Related(WarehousePrimary::MaintenanceProgress);
    CurrentRequestWork => "current-request-work", Originals(EvidenceFamily::OperationalSamples);
    Replication => "replication", Scoped(EvidenceFamily::ReplicationSamples);
    ConnectionOutcomes => "connection-outcomes", Originals(EvidenceFamily::OperationalSamples);
    WaitCounters => "wait-counters", Scoped(EvidenceFamily::WaitCounterSamples);
    Cleanup => "cleanup", Originals(EvidenceFamily::OperationalSamples);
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
    let report = ArchivedReport { name: "settings", family: EvidenceFamily::SettingObservations, primary: None };
    assert_eq!(Analysis::Report(report).name(), "settings");
    assert_eq!(Analysis::Report(report).families(), &[EvidenceFamily::SettingObservations]);
    assert_eq!(Analysis::Report(report).admission(), Admission::Scoped);

    let runtime_fragments =
        ArchivedReport { name: "runtime-fragments", family: EvidenceFamily::QueryRuntime, primary: None };
    assert_eq!(Analysis::Report(runtime_fragments).families(), &[EvidenceFamily::QueryRuntime]);
    assert_eq!(Analysis::Report(runtime_fragments).admission(), Admission::Scoped);

    let page_waits = ArchivedReport {
        name: "page-waits",
        family: EvidenceFamily::OperationalSamples,
        primary: Some(WarehousePrimary::PageWaits),
    };
    assert_eq!(Analysis::Report(page_waits).read(), Related(WarehousePrimary::PageWaits));
    assert_eq!(Analysis::Report(page_waits).families(), &[EvidenceFamily::OperationalSamples]);
    assert_eq!(Analysis::Report(page_waits).admission(), Admission::Scoped);

    let page_server_reads = ArchivedReport {
        name: "page-server-reads",
        family: EvidenceFamily::QueryRuntime,
        primary: Some(WarehousePrimary::QueryRuntime),
    };
    assert_eq!(Analysis::Report(page_server_reads).read(), Related(WarehousePrimary::QueryRuntime));
    assert_eq!(Analysis::Report(page_server_reads).families(), &[EvidenceFamily::QueryRuntime]);
    assert_eq!(Analysis::Report(page_server_reads).admission(), Admission::Originals);
}
