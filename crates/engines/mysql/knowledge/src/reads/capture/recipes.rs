//! Every bounded read of a MySQL or MariaDB server, in one table.
//! A row says what a host registers, how far the budget can reach and which statements the read sends.
use super::{
    activity, blocking,
    database::{DatabaseQuery, ScheduledEvents},
    events::DeadlockHistory,
    galera::Galera,
    group_replication::GroupReplication,
    instance::{InstanceQuery, NativeFailures, SessionMemory},
    paged, progress,
    runtime_distributions::RuntimeDistributions,
    settings_profile, thread_pool,
    thread_pool::ThreadPool,
};
use crate::paged_capture::MysqlSnapshotKind::{
    Catalog, Cleanup, Operational, Replication, Settings, StatementCounters, StatementDefinitions,
};
use crate::read_request::{
    ReadDeclaration,
    ReadKind::{self, Instance, Snapshot},
};
use crate::reads::{Flavor, native, native::catalog::Kind};
use crate::resource_discovery::InstanceRead;
use culprit_model::{Result, error::DeclaredRight};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::DeclaredReads};

pub mod rights;
mod statements;
#[cfg(test)]
mod tests;

/// The server that a read meets. Its product and release choose the text of some statements.
#[derive(Clone, Copy)]
pub struct Server<'a> {
    pub flavor: Flavor,
    pub version: &'a str,
    /// Whether the read runs under the built-in safety policy, which also admits the instance that answers.
    pub profiled: bool,
}

macro_rules! reads {
    (@row $id:literal, $version:literal, $purpose:ident, [$($kind:tt)+], $guarded:literal, $limit:expr, $rights:expr, $statements:expr) => {
        ReadDeclaration {
            id: $id, version: $version, purpose: RecipePurpose::$purpose, kind: $($kind)+,
            guarded: $guarded, limit: $limit, rights: $rights, statements: $statements,
        }
    };
    ($($id:literal, $version:literal, $purpose:ident, [$($kind:tt)+] $(or [$($also:tt)+])?, $guarded:literal, $limit:expr, $rights:expr, $statements:expr;)+) => {
        pub const DECLARED: &[ReadDeclaration] =
            &[$(reads!(@row $id, $version, $purpose, [$($kind)+], $guarded, $limit, $rights, $statements)),+];

        impl ReadKind {
            /// The row of this read. A kind without one does not compile.
            pub(crate) fn declared(self) -> &'static ReadDeclaration {
                match self {
                    $($($kind)+ $(| $($also)+)? => const {
                        &reads!(@row $id, $version, $purpose, [$($kind)+], $guarded, $limit, $rights, $statements)
                    }),+
                }
            }
        }
    };
}

// Recipe ID and version, purpose, read, whether the built-in safety policy covers it, budget, rights, statements.
reads! {
    "mysql.activity", 3, Baseline, [ReadKind::Activity], true, activity::bounded_budget, rights::EVERY_SESSION, statements::activity;
    "mysql.blocking", 1, Investigation, [ReadKind::Blocking], true, blocking::bounded_budget, rights::EVERY_SESSION, statements::blocking;
    "mysql.metadata-lock-context", 1, Investigation, [ReadKind::MetadataLocks], true, blocking::metadata_budget, rights::EVERY_SESSION, statements::metadata_locks;
    "mysql.deadlock-history", 3, Baseline, [ReadKind::DeadlockHistory], true, DeadlockHistory::budget, rights::PROCESS, statements::deadlocks;
    "mysql.statement-counters", 2, Baseline, [Snapshot(StatementCounters)], false, CollectionBudget::clone, rights::INSTRUMENTS, paged::statements::declared;
    "mysql.operational", 6, Baseline, [Snapshot(Operational)], false, CollectionBudget::clone, rights::COUNTERS, paged::statements::declared;
    "mysql.replication", 2, Baseline, [Snapshot(Replication)], false, CollectionBudget::clone, rights::REPLICATION, paged::statements::declared;
    "mysql.settings", 2, Baseline, [Snapshot(Settings)], true, settings_profile::bounded_budget, rights::OPEN, paged::statements::declared;
    "mysql.native-failures", 1, Baseline, [Instance(InstanceRead::NativeFailures)], false, NativeFailures::budget, rights::INSTRUMENTS, statements::error_log;
    "mysql.runtime-distributions", 1, Investigation, [ReadKind::RuntimeDistributions], false, RuntimeDistributions::budget, rights::INSTRUMENTS, statements::runtime_distributions;
    "mysql.session-memory", 1, Investigation, [Instance(InstanceRead::SessionMemory)], false, SessionMemory::budget, rights::INSTRUMENTS, statements::session_memory;
    "mysql.group-replication", 1, Investigation, [Instance(InstanceRead::GroupReplication)], false, GroupReplication::budget, rights::INSTRUMENTS, statements::group_replication;
    "mariadb.galera", 1, Investigation, [Instance(InstanceRead::Galera)], false, Galera::budget, rights::OPEN, statements::galera;
    "mariadb.thread-pool", 1, Investigation, [Instance(InstanceRead::ThreadPool)], false, ThreadPool::budget, rights::PROCESS, statements::thread_pool;
    "mysql.jobs", 1, Investigation, [ReadKind::Jobs], false, ScheduledEvents::budget, rights::EVENTS, statements::jobs;
    "mysql.current-request-work", 2, Investigation, [ReadKind::CurrentRequestWork], true, progress::bounded_budget, rights::INSTRUMENTS, statements::current_request;
    "mysql.statement-definitions", 2, Investigation, [Snapshot(StatementDefinitions)], false, CollectionBudget::clone, rights::INSTRUMENTS, paged::statements::declared;
    "mysql.cleanup", 2, Investigation, [Snapshot(Cleanup)], false, CollectionBudget::clone, rights::PROCESS, paged::statements::declared;
    "mysql.tables", 1, Investigation, [Snapshot(Catalog(Kind::Tables))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.indexes", 1, Investigation, [Snapshot(Catalog(Kind::Indexes))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.columns", 1, Investigation, [Snapshot(Catalog(Kind::Columns))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.foreign-keys", 1, Investigation, [Snapshot(Catalog(Kind::ForeignKeys))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.check-constraints", 1, Investigation, [Snapshot(Catalog(Kind::Checks))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.objects", 1, Investigation, [Snapshot(Catalog(Kind::Objects))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.triggers", 1, Investigation, [Snapshot(Catalog(Kind::Triggers))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.partitions", 1, Investigation, [Snapshot(Catalog(Kind::Partitions))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.statistics", 1, Investigation, [Snapshot(Catalog(Kind::Statistics))] or [Snapshot(Catalog(Kind::Histograms))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.sequences", 1, Investigation, [Snapshot(Catalog(Kind::Sequences))], false, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
}

/// The two releases that the built-in safety policy covers.
const GUARDED_SERVERS: [Server<'static>; 2] = [
    Server { flavor: Flavor::Mysql, version: "8.4.0", profiled: true },
    Server { flavor: Flavor::Mariadb, version: "11.8.0-MariaDB", profiled: true },
];

impl ReadDeclaration {
    /// Every statement that the read can send to this server, after the session's own setup.
    pub fn statements(&self, server: Server<'_>) -> Result<Vec<String>> {
        (self.statements)(self, server)
    }

    /// What the built-in safety policy signs. Both servers get the first statement in the same words.
    pub fn guarded_templates(&self) -> Result<Vec<String>> {
        if !self.guarded {
            return Err(crate::invalid());
        }
        let [mysql, mariadb] = GUARDED_SERVERS;
        let mut templates = self.statements(mysql)?;
        templates.extend(self.statements(mariadb)?.into_iter().skip(1));
        Ok(templates)
    }
}

fn answers(read: InstanceRead, platform: &native::instance::Platform) -> bool {
    let native::instance::Platform { flavor, version, performance_schema, .. } = platform;
    match read {
        InstanceRead::NativeFailures => {
            native::error_log::availability(*flavor, version, *performance_schema)
                == native::error_log::Availability::Available
        }
        InstanceRead::GroupReplication => native::group_replication::supported(*flavor, version, *performance_schema),
        InstanceRead::ThreadPool => thread_pool::supported(platform),
        InstanceRead::Galera => native::galera::supported(*flavor, version),
        InstanceRead::SessionMemory => {
            native::session_memory::availability(*flavor, version, *performance_schema)
                == native::session_memory::Availability::Available
        }
    }
}

pub fn instance_reads(platform: &native::instance::Platform) -> Vec<InstanceRead> {
    let shared = DECLARED.iter().filter_map(|read| match read.kind {
        Instance(kind) => Some(kind),
        _ => None,
    });
    shared.filter(|read| answers(*read, platform)).collect()
}

/// What a host registers for MySQL and MariaDB.
pub const DECLARED_READS: DeclaredReads = DeclaredReads { sources: crate::reads::sources::ALL, rights: rights_of };

fn rights_of(recipe: &str) -> &'static [DeclaredRight] {
    DECLARED.iter().find(|read| read.id == recipe).map_or(&[], |read| read.rights)
}
