//! One source-owned catalog selects existing native readers and declares their bounded construction envelopes.
use super::{
    activity, blocking, events, galera, group_replication, progress, runtime_distributions, settings_profile,
    thread_pool,
};
use crate::paged_capture::MysqlSnapshotKind;
use crate::read_request::{ReadDeclaration, ReadKind};
use crate::reads::{
    acquire::{native_failures, session_memory},
    native,
};
use crate::resource_discovery::InstanceRead;
use culprit_protocol::CollectionBudget;
use culprit_protocol::RecipePurpose;

impl ReadKind {
    pub fn clamp(self, requested: &CollectionBudget) -> CollectionBudget {
        let apply: fn(&CollectionBudget) -> CollectionBudget = match self {
            Self::Activity => activity::bounded_budget,
            Self::Blocking => blocking::bounded_budget,
            Self::MetadataLocks => blocking::metadata_budget,
            Self::RuntimeDistributions => runtime_distributions::bounded_budget,
            Self::Instance(InstanceRead::NativeFailures) => native_failures::bounded_budget,
            Self::Jobs => crate::jobs::event_budget,
            Self::Instance(InstanceRead::SessionMemory) => session_memory::bounded_budget,
            Self::Snapshot(MysqlSnapshotKind::Settings) => settings_profile::bounded_budget,
            Self::Instance(InstanceRead::GroupReplication) => group_replication::bounded_budget,
            Self::Instance(InstanceRead::ThreadPool) => thread_pool::bounded_budget,
            Self::Instance(InstanceRead::Galera) => galera::bounded_budget,
            Self::CurrentRequestWork => progress::bounded_budget,
            Self::DeadlockHistory => events::bounded_budget,
            Self::Snapshot(_) => CollectionBudget::clone,
        };
        apply(requested)
    }

    fn read_on_instance(self, platform: &native::instance::Platform) -> Option<InstanceRead> {
        let Self::Instance(read) = self else { return None };
        let available = match read {
            InstanceRead::NativeFailures => {
                native::error_log::availability(platform.flavor, &platform.version, platform.performance_schema)
                    == native::error_log::Availability::Available
            }
            InstanceRead::GroupReplication => {
                native::group_replication::supported(platform.flavor, &platform.version, platform.performance_schema)
            }
            InstanceRead::ThreadPool => thread_pool::supported(platform),
            InstanceRead::Galera => native::galera::supported(platform.flavor, &platform.version),
            InstanceRead::SessionMemory => {
                native::session_memory::availability(platform.flavor, &platform.version, platform.performance_schema)
                    == native::session_memory::Availability::Available
            }
        };
        available.then_some(read)
    }
}

struct Registration {
    id: &'static str,
    version: u32,
    purpose: RecipePurpose,
    acquisition: ReadKind,
}
impl Registration {
    const fn baseline(id: &'static str, acquisition: ReadKind) -> Self {
        Self { id, version: 1, purpose: RecipePurpose::Baseline, acquisition }
    }
    const fn investigation(id: &'static str, acquisition: ReadKind) -> Self {
        Self { id, version: 1, purpose: RecipePurpose::Investigation, acquisition }
    }
    fn declaration(&self) -> ReadDeclaration {
        ReadDeclaration {
            id: self.id,
            version: self.version,
            purpose: self.purpose,
            kind: self.acquisition,
            budget: self.acquisition.clamp(&CollectionBudget::upper_limits()),
        }
    }
}

const REGISTRATIONS: &[Registration] = &[
    Registration { version: 3, ..Registration::baseline("mysql.activity", ReadKind::Activity) },
    Registration::investigation("mysql.blocking", ReadKind::Blocking),
    Registration::investigation("mysql.metadata-lock-context", ReadKind::MetadataLocks),
    Registration { version: 2, ..Registration::baseline("mysql.deadlock-history", ReadKind::DeadlockHistory) },
    Registration {
        version: 2,
        ..Registration::baseline("mysql.statement-counters", ReadKind::Snapshot(MysqlSnapshotKind::StatementCounters))
    },
    Registration {
        version: 5,
        ..Registration::baseline("mysql.operational", ReadKind::Snapshot(MysqlSnapshotKind::Operational))
    },
    Registration {
        version: 2,
        ..Registration::baseline("mysql.replication", ReadKind::Snapshot(MysqlSnapshotKind::Replication))
    },
    Registration {
        version: 2,
        ..Registration::baseline("mysql.settings", ReadKind::Snapshot(MysqlSnapshotKind::Settings))
    },
    Registration::baseline("mysql.native-failures", ReadKind::Instance(InstanceRead::NativeFailures)),
    Registration::investigation("mysql.runtime-distributions", ReadKind::RuntimeDistributions),
    Registration::investigation("mysql.session-memory", ReadKind::Instance(InstanceRead::SessionMemory)),
    Registration::investigation("mysql.group-replication", ReadKind::Instance(InstanceRead::GroupReplication)),
    Registration::investigation("mariadb.galera", ReadKind::Instance(InstanceRead::Galera)),
    Registration::investigation("mariadb.thread-pool", ReadKind::Instance(InstanceRead::ThreadPool)),
    Registration::investigation("mysql.jobs", ReadKind::Jobs),
    Registration {
        version: 2,
        ..Registration::investigation("mysql.current-request-work", ReadKind::CurrentRequestWork)
    },
    Registration {
        version: 2,
        ..Registration::investigation(
            "mysql.statement-definitions",
            ReadKind::Snapshot(MysqlSnapshotKind::StatementDefinitions),
        )
    },
    Registration::investigation("mysql.cleanup", ReadKind::Snapshot(MysqlSnapshotKind::Cleanup)),
    Registration::investigation(
        "mysql.tables",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Tables)),
    ),
    Registration::investigation(
        "mysql.indexes",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Indexes)),
    ),
    Registration::investigation(
        "mysql.columns",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Columns)),
    ),
    Registration::investigation(
        "mysql.foreign-keys",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::ForeignKeys)),
    ),
    Registration::investigation(
        "mysql.check-constraints",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Checks)),
    ),
    Registration::investigation(
        "mysql.objects",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Objects)),
    ),
    Registration::investigation(
        "mysql.triggers",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Triggers)),
    ),
    Registration::investigation(
        "mysql.partitions",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Partitions)),
    ),
    Registration::investigation(
        "mysql.statistics",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Statistics)),
    ),
    Registration::investigation(
        "mysql.sequences",
        ReadKind::Snapshot(MysqlSnapshotKind::Catalog(native::catalog::Kind::Sequences)),
    ),
];

pub fn read_declarations() -> Vec<ReadDeclaration> {
    REGISTRATIONS.iter().map(Registration::declaration).collect()
}
pub fn instance_reads(platform: &native::instance::Platform) -> Vec<InstanceRead> {
    REGISTRATIONS.iter().filter_map(|registration| registration.acquisition.read_on_instance(platform)).collect()
}
