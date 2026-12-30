//! Every bounded read of a MySQL or MariaDB server, in one table.
//! A row says what a host registers, how far the budget can reach and which statements the read sends.
use super::{
    activity, blocking,
    database::{DatabaseQuery, ScheduledEvents},
    events::DeadlockHistory,
    galera::Galera,
    group_replication::GroupReplication,
    instance::{InstanceQuery, NativeFailures, SessionMemory},
    member_log::MemberLog,
    paged,
    profile::measured,
    progress,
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
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget, RecipePurpose,
    recipes::{DeclaredReads, rights_among},
};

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
    (@row $id:literal, $version:literal, $purpose:ident, [$($kind:tt)+], $approved:expr, $limit:expr, $rights:expr, $statements:expr) => {
        ReadDeclaration {
            id: $id, version: $version, purpose: RecipePurpose::$purpose, kind: $($kind)+,
            approved: $approved, limit: $limit, rights: $rights, statements: $statements,
        }
    };
    ($($id:literal, $version:literal, $purpose:ident, [$($kind:tt)+] $(or [$($also:tt)+])?, $approved:expr, $limit:expr, $rights:expr, $statements:expr;)+) => {
        pub const DECLARED: &[ReadDeclaration] =
            &[$(reads!(@row $id, $version, $purpose, [$($kind)+], $approved, $limit, $rights, $statements)),+];

        impl ReadKind {
            /// The row of this read. A kind without one does not compile.
            pub(crate) fn declared(self) -> &'static ReadDeclaration {
                match self {
                    $($($kind)+ $(| $($also)+)? => const {
                        &reads!(@row $id, $version, $purpose, [$($kind)+], $approved, $limit, $rights, $statements)
                    }),+
                }
            }
        }
    };
}

// Recipe ID and version, purpose, read, the releases that the built-in safety policy covers, budget, rights, statements.
reads! {
    "mysql.activity", 5, Baseline, [ReadKind::Activity], measured::EVERY, activity::bounded_budget, rights::EVERY_SESSION, statements::activity;
    "mysql.blocking", 5, Investigation, [ReadKind::Blocking], measured::EVERY, blocking::bounded_budget, rights::EVERY_SESSION, statements::blocking;
    "mysql.metadata-lock-context", 5, Investigation, [ReadKind::MetadataLocks], measured::EVERY, blocking::metadata_budget, rights::EVERY_SESSION, statements::metadata_locks;
    "mysql.deadlock-history", 3, Baseline, [ReadKind::DeadlockHistory], measured::EVERY, DeadlockHistory::budget, rights::PROCESS, statements::deadlocks;
    "mysql.statement-counters", 3, Baseline, [Snapshot(StatementCounters)], measured::NONE, CollectionBudget::clone, rights::INSTRUMENTS, paged::statements::declared;
    "mysql.operational", 6, Baseline, [Snapshot(Operational)], measured::NONE, CollectionBudget::clone, rights::COUNTERS, paged::statements::declared;
    "mysql.replication", 2, Baseline, [Snapshot(Replication)], measured::NONE, CollectionBudget::clone, rights::REPLICATION, paged::statements::declared;
    "mysql.settings", 2, Baseline, [Snapshot(Settings)], measured::EVERY, settings_profile::bounded_budget, rights::OPEN, paged::statements::declared;
    "mysql.native-failures", 1, Baseline, [Instance(InstanceRead::NativeFailures)], measured::NONE, NativeFailures::budget, rights::INSTRUMENTS, statements::error_log;
    "mysql.runtime-distributions", 1, Investigation, [ReadKind::RuntimeDistributions], measured::NONE, RuntimeDistributions::budget, rights::INSTRUMENTS, statements::runtime_distributions;
    "mysql.session-memory", 1, Investigation, [Instance(InstanceRead::SessionMemory)], measured::NONE, SessionMemory::budget, rights::INSTRUMENTS, statements::session_memory;
    "mysql.group-replication", 2, Baseline, [Instance(InstanceRead::GroupReplication)], measured::MYSQL, GroupReplication::budget, rights::INSTRUMENTS, statements::group_replication;
    "mysql.group-member-log", 1, Investigation, [ReadKind::GroupMemberLog], measured::MYSQL_ERROR_LOG, MemberLog::budget, rights::INSTRUMENTS, statements::member_log;
    "mariadb.galera", 1, Investigation, [Instance(InstanceRead::Galera)], measured::NONE, Galera::budget, rights::OPEN, statements::galera;
    "mariadb.thread-pool", 1, Investigation, [Instance(InstanceRead::ThreadPool)], measured::NONE, ThreadPool::budget, rights::PROCESS, statements::thread_pool;
    "mysql.jobs", 1, Investigation, [ReadKind::Jobs], measured::NONE, ScheduledEvents::budget, rights::EVENTS, statements::jobs;
    "mysql.current-request-work", 3, Investigation, [ReadKind::CurrentRequestWork], measured::EVERY, progress::bounded_budget, rights::INSTRUMENTS, statements::current_request;
    "mysql.statement-definitions", 3, Investigation, [Snapshot(StatementDefinitions)], measured::NONE, CollectionBudget::clone, rights::INSTRUMENTS, paged::statements::declared;
    "mysql.cleanup", 2, Investigation, [Snapshot(Cleanup)], measured::NONE, CollectionBudget::clone, rights::PROCESS, paged::statements::declared;
    "mysql.tables", 2, Baseline, [Snapshot(Catalog(Kind::Tables))], measured::EVERY, paged::catalog_budget, rights::TABLES, paged::statements::declared;
    "mysql.indexes", 2, Baseline, [Snapshot(Catalog(Kind::Indexes))], measured::EVERY, paged::catalog_budget, rights::TABLES, paged::statements::declared;
    "mysql.columns", 1, Investigation, [Snapshot(Catalog(Kind::Columns))], measured::NONE, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.foreign-keys", 1, Investigation, [Snapshot(Catalog(Kind::ForeignKeys))], measured::NONE, CollectionBudget::clone, rights::FOREIGN_KEYS, paged::statements::declared;
    "mysql.check-constraints", 1, Investigation, [Snapshot(Catalog(Kind::Checks))], measured::NONE, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.objects", 1, Investigation, [Snapshot(Catalog(Kind::Objects))], measured::NONE, CollectionBudget::clone, rights::ROUTINES, paged::statements::declared;
    "mysql.triggers", 1, Investigation, [Snapshot(Catalog(Kind::Triggers))], measured::NONE, CollectionBudget::clone, rights::TRIGGERS, paged::statements::declared;
    "mysql.partitions", 1, Investigation, [Snapshot(Catalog(Kind::Partitions))], measured::NONE, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.statistics", 2, Investigation, [Snapshot(Catalog(Kind::Statistics))] or [Snapshot(Catalog(Kind::Histograms))], measured::NONE, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
    "mysql.sequences", 1, Investigation, [Snapshot(Catalog(Kind::Sequences))], measured::NONE, CollectionBudget::clone, rights::TABLES, paged::statements::declared;
}

impl ReadDeclaration {
    /// Every statement that the read can send to this server, after the session's own setup.
    pub fn statements(&self, server: Server<'_>) -> Result<Vec<String>> {
        (self.statements)(self, server)
    }

    /// Everything that the read can send to any release that Culprit was tested with.
    pub fn every_statement(&self) -> Result<Vec<String>> {
        let sent = measured::EVERY.iter().map(|release| {
            let version = release.first_version();
            self.statements(Server { flavor: release.flavor(), version: &version, profiled: true })
        });
        Ok(sent.collect::<Result<Vec<_>>>()?.concat())
    }

    /// Whether the built-in safety policy covers this read on some release.
    pub fn is_guarded(&self) -> bool {
        !self.approved.is_empty()
    }

    /// What the built-in safety policy signs: the statements for each approved release.
    pub fn guarded_templates(&self) -> Result<Vec<String>> {
        if !self.is_guarded() {
            return Err(crate::invalid());
        }
        let mut templates = Vec::new();
        for release in self.approved {
            let version = release.first_version();
            for statement in self.statements(Server { flavor: release.flavor(), version: &version, profiled: true })? {
                if !templates.contains(&statement) {
                    templates.push(statement);
                }
            }
        }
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
        InstanceRead::GroupReplication => native::group_replication::supported(*flavor, version),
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
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: crate::reads::sources::ALL,
    rights: |recipe| rights_among(DECLARED.iter().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};
