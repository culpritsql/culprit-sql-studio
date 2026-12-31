//! Every bounded PostgreSQL read, in one table. Listing, admission, safety and dispatch use the same row.
//! It says how far the budget can reach and which statements the read sends.
use super::{activity, native, paged, progress};
use crate::family::rights::{ALL_STATS, OPEN, SEQUENCES, TABLES};
use crate::paged_capture::PageRead::{
    self, Catalog, Cleanup, Definitions, Indexes, InstanceOperational, Operational, Replication, Sequences, Settings,
    Statements, Tables,
};
use crate::retention::MAX_RETENTION_HOLDERS;
use culprit_model::{Result, SharedResourceKind::Instance, error::DeclaredRight, releases::Release};
use culprit_protocol::{
    CatalogDefinitionKind as Kind, CollectionBudget, RecipePurpose,
    recipes::{
        DeclaredReads,
        RecipeSubject::{self, Database, Shared},
        rights_among,
    },
};

pub(super) mod statements;
#[cfg(test)]
mod tests;

pub use culprit_model::releases::Releases;

const fn release(name: &'static str, major: &'static [u32]) -> Release {
    Release { name, numbers: major }
}

/// The releases that the statements are written for, the oldest first. A later one gets those of the last.
pub const RELEASES: &[Release] = &[
    release("14", &[14]),
    release("15", &[15]),
    release("16", &[16]),
    release("17", &[17]),
    release("18", &[18]),
    release("19", &[19]),
];

/// The counters are complete since version 1.9 of `pg_stat_statements`, which came with 14.
const SINCE_14: Releases = Releases::Since(release("14", &[14]));
/// Two readings of a standby's conflicts can only be compared if the server says how it fetches its statistics. 15 was the
/// first to say it.
const SINCE_15: Releases = Releases::Since(release("15", &[15]));
/// `pg_stat_get_backend_subxact` came with 16.
const SINCE_16: Releases = Releases::Since(release("16", &[16]));
/// `pg_stat_subscription_stats` says since 18 which conflicts stopped the worker of a subscription.
pub(super) const SINCE_18: Releases = Releases::Since(release("18", &[18]));

/// What the server says for this release, without a minor one.
pub fn version_of(release: &Release) -> u32 {
    release.numbers[0] * 10_000
}

/// The releases on which the built-in safety policy covers the read with this ID. An unknown read is covered on none.
pub fn approved(recipe: &str) -> Releases {
    REGISTRATIONS.iter().find(|read| read.id == recipe).map_or(Releases::NONE, |read| read.approved)
}

/// Refuse a server that the approval doesn't cover. A read that a person starts has no approval and goes to every server.
pub(super) fn check_release(approved: Option<Releases>, version: u32) -> Result<()> {
    approved.map_or(Ok(()), |approved| approved.admit("PostgreSQL", RELEASES, &[version / 10_000]))
}

/// A capture gives up early, so a slow server keeps its capacity for its own work.
pub(super) const TELEMETRY: CollectionBudget =
    CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 5_000, ..CollectionBudget::ordinary_read() };

#[derive(Clone, Copy)]
pub enum Route {
    Activity,
    Blocking,
    Jobs,
    MaintenanceProgress,
    CurrentRequestWork,
    TransactionMetadata,
    SubscriptionWriters,
    ReadableSecondaryRecovery,
    Snapshot(PageRead),
}

impl Route {
    /// What one capture may cost when its caller asks for this much.
    pub fn bounded(self, requested: &CollectionBudget) -> CollectionBudget {
        requested.intersection(&self.declared().limit)
    }
}

#[derive(Clone)]
pub struct Registration {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub subject: RecipeSubject,
    pub route: Route,
    /// The releases on which the built-in safety policy covers this read. It signs the statements of each one that is known.
    pub approved: Releases,
    /// The most that one capture may cost. A caller can only ask for less.
    pub limit: CollectionBudget,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
    statements: fn(&Self, u32) -> Result<Vec<String>>,
}

/// So many places a server has for each connection, unless somebody changed it.
/// https://www.postgresql.org/docs/current/runtime-config-locks.html
const LOCKS_OF_ONE_CONNECTION: u64 = 64;

/// The locks on the catalogs that a read looks into, and one of so many of the server's places for what it reads there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockLimit {
    pub own: u64,
    pub one_of: Option<u64>,
}

impl Registration {
    /// Every statement that the read can send to a server of this version, in the order of their first use.
    /// Object names and extension columns are examples, and another budget changes only the numbers.
    pub fn statements(&self, version: u32) -> Result<Vec<String>> {
        (self.statements)(self, version)
    }

    /// The most locks that one transaction of this read has at once. All sessions of a server share one table of locks, and
    /// once it's full, their statements fail. `dev/postgres_read_cost.py` counts them.
    pub fn most_locks(&self) -> LockLimit {
        let one_of = matches!(self.route, Route::Snapshot(Sequences)).then_some(native::sequences::PLACES_FOR_ONE);
        LockLimit { own: LOCKS_OF_ONE_CONNECTION, one_of }
    }

    /// Whether the built-in safety policy covers this read on some release.
    pub fn is_guarded(&self) -> bool {
        !self.approved.is_empty()
    }

    /// What the built-in safety policy signs: the statements, and the settings that one of them may name.
    pub fn guarded_templates(&self) -> Result<Vec<String>> {
        if !self.is_guarded() {
            return Err(native::invalid());
        }
        let mut templates = Vec::new();
        for release in self.approved.among(RELEASES) {
            for statement in self.statements(version_of(release))? {
                if !templates.contains(&statement) {
                    templates.push(statement);
                }
            }
        }
        if matches!(self.route, Route::Snapshot(Settings)) {
            templates.extend(crate::settings::SELECTED.names().map(str::to_owned));
        }
        Ok(templates)
    }
}

macro_rules! recipes {
    (@row $id:literal, $version:literal, $purpose:ident, $subject:expr, [$($route:tt)+], $approved:expr, $limit:expr, $rights:expr, $statements:expr) => {
        Registration {
            id: $id, version: $version, purpose: RecipePurpose::$purpose, subject: $subject, route: $($route)+,
            approved: $approved, limit: $limit, rights: $rights, statements: $statements,
        }
    };
    ($($id:literal, $version:literal, $purpose:ident, $subject:expr, [$($route:tt)+] $(or [$($also:tt)+])?, $approved:expr, $limit:expr, $rights:expr, $statements:expr;)+) => {
        pub const REGISTRATIONS: &[Registration] =
            &[$(recipes!(@row $id, $version, $purpose, $subject, [$($route)+], $approved, $limit, $rights, $statements)),+];

        impl Route {
            /// The row of this read. A read without one does not compile.
            pub fn declared(self) -> &'static Registration {
                match self {
                    $($($route)+ $(| $($also)+)? => const {
                        &recipes!(@row $id, $version, $purpose, $subject, [$($route)+], $approved, $limit, $rights, $statements)
                    }),+
                }
            }
        }
    };
}

const PAGES: CollectionBudget = CollectionBudget::upper_limits();
/// A short list that a schedule reads. On PostgreSQL 14 to 18 none of them took more than 0.3 s in all.
const SHORT_LIST: CollectionBudget = CollectionBudget { max_queries: 8, ..TELEMETRY };
/// The row that says what the read covers, and as many holders as one answer can have.
const CLEANUP: CollectionBudget =
    CollectionBudget { max_snapshot_rows: MAX_RETENTION_HOLDERS as u32 + 1, ..SHORT_LIST };

// Recipe ID and version, purpose, subject, read, the releases that the built-in safety policy covers, budget, rights, statements.
recipes! {
    "postgres.readable-secondary-recovery", 2, Investigation, Database, [Route::ReadableSecondaryRecovery], SINCE_15, native::readable_secondary_recovery::acquire::LIMIT, ALL_STATS, statements::recovery;
    "postgres.transaction-metadata", 5, Investigation, Database, [Route::TransactionMetadata], SINCE_16, native::transaction_metadata::LIMIT, ALL_STATS, statements::transactions;
    "postgres.subscription-writers", 1, Investigation, Database, [Route::SubscriptionWriters], Releases::NONE, native::subscription_writers::LIMIT, ALL_STATS, statements::subscription_writers;
    // The standard period of five minutes finds a failed job soon, and the most that the read took is 0.3% of one core then.
    "postgres.timescale-jobs", 6, Baseline, Database, [Route::Jobs], Releases::Every, native::jobs::LIMIT, native::jobs::RIGHTS, native::jobs::statements;
    "postgres.activity", 10, Baseline, Database, [Route::Activity], Releases::Every, activity::LIMIT, ALL_STATS, statements::activity;
    // A person asks for this read. No case asks for it yet, so an approval would do nothing, and nobody has measured its cost.
    // It gets one with its numbers once a lock wait asks how far the CREATE INDEX or VACUUM is that it waits for.
    "postgres.maintenance-progress", 2, Investigation, Database, [Route::MaintenanceProgress], Releases::NONE, progress::LIMIT, ALL_STATS, statements::maintenance;
    "postgres.current-request-work", 2, Investigation, Database, [Route::CurrentRequestWork], Releases::Every, progress::CURRENT_WORK_LIMIT, ALL_STATS, statements::current_work;
    "postgres.blocking", 9, Investigation, Database, [Route::Blocking], Releases::Every, native::activity::blocking::capture::LIMIT, ALL_STATS, statements::blocking;
    "postgres.statement-counters", 5, Baseline, Database, [Route::Snapshot(Statements)], SINCE_14, paged::STATEMENTS_LIMIT, ALL_STATS, paged::statements;
    "postgres.statement-definitions", 3, Investigation, Database, [Route::Snapshot(Definitions)], Releases::NONE, paged::DEFINITIONS_LIMIT, ALL_STATS, paged::statements;
    "postgres.operational", 3, Baseline, Database, [Route::Snapshot(Operational)], Releases::Every, SHORT_LIST, OPEN, paged::statements;
    "postgres.instance-operational", 1, Baseline, Shared(Instance), [Route::Snapshot(InstanceOperational)], Releases::Every, SHORT_LIST, ALL_STATS, paged::statements;
    "postgres.settings", 3, Baseline, Database, [Route::Snapshot(Settings)], Releases::Every, paged::SETTINGS_LIMIT, OPEN, paged::statements;
    "postgres.tables", 4, Baseline, Database, [Route::Snapshot(Tables)], Releases::Every, paged::CATALOG_LIMIT, OPEN, paged::statements;
    "postgres.indexes", 4, Baseline, Database, [Route::Snapshot(Indexes)], Releases::Every, paged::CATALOG_LIMIT, ALL_STATS, paged::statements;
    "postgres.replication", 2, Baseline, Database, [Route::Snapshot(Replication)], Releases::Every, SHORT_LIST, ALL_STATS, paged::statements;
    "postgres.sequences", 2, Baseline, Database, [Route::Snapshot(Sequences)], Releases::Every, paged::SEQUENCES_LIMIT, SEQUENCES, paged::statements;
    "postgres.cleanup", 2, Baseline, Database, [Route::Snapshot(Cleanup)], Releases::Every, CLEANUP, ALL_STATS, paged::statements;
    "postgres.columns", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Columns))], Releases::NONE, PAGES, OPEN, paged::statements;
    "postgres.foreign-keys", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::ForeignKeys))], Releases::NONE, PAGES, OPEN, paged::statements;
    // Only a scan asks for the unvalidated constraints alone.
    "postgres.check-constraints", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Checks))]
        or [Route::Snapshot(Catalog(Kind::UnvalidatedChecks | Kind::UnvalidatedConstraints))], Releases::NONE, PAGES, OPEN, paged::statements;
    "postgres.objects", 2, Investigation, Database, [Route::Snapshot(Catalog(Kind::Objects))], Releases::NONE, PAGES, OPEN, paged::statements;
    "postgres.triggers", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Triggers))], Releases::NONE, PAGES, OPEN, paged::statements;
    "postgres.partitions", 2, Investigation, Database, [Route::Snapshot(Catalog(Kind::Partitions))], Releases::NONE, PAGES, OPEN, paged::statements;
    "postgres.statistics", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Statistics))], Releases::NONE, PAGES, TABLES, paged::statements;
}

/// What a host registers for PostgreSQL.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: crate::scan_sources::ALL,
    rights: |recipe| rights_among(REGISTRATIONS.iter().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};
