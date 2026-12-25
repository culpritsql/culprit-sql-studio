//! Every bounded PostgreSQL read, in one table. Listing, admission, safety and dispatch use the same row.
//! It says how far the budget can reach and which statements the read sends.
use super::{activity, native, paged, progress};
use crate::family::rights::{ALL_STATS, OPEN, TABLES};
use crate::paged_capture::PageRead::{
    self, Catalog, Cleanup, Definitions, Indexes, InstanceOperational, Operational, Replication, Sequences, Settings,
    Statements, Tables,
};
use culprit_model::{
    Result,
    SharedResourceKind::Instance,
    error::{DeclaredRight, SourceRefusal},
};
use culprit_protocol::{
    CatalogDefinitionKind as Kind, CollectionBudget, RecipePurpose,
    recipes::RecipeSubject::{self, Database, Shared},
};

pub(super) mod statements;
#[cfg(test)]
mod tests;

/// The release that the built-in safety policy covers.
pub const TESTED_MAJOR: u32 = 18;

/// Refuse a server of another release than the approval covers. Without an approval every supported one is read.
pub(super) fn check_release(approved_major: Option<u32>, version: u32) -> Result<()> {
    let major = version / 10_000;
    match approved_major {
        Some(approved) if approved != major => {
            let approved = format!("PostgreSQL {approved}");
            Err(SourceRefusal::unapproved_release(&format!("PostgreSQL {major}"), &[&approved]).into_error())
        }
        _ => Ok(()),
    }
}

/// A capture gives up early, so a slow server keeps its capacity for its own work.
pub(super) const TELEMETRY: CollectionBudget =
    CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 5_000, ..CollectionBudget::upper_limits() };

#[derive(Clone, Copy)]
pub enum Route {
    Activity,
    Blocking,
    Jobs,
    MaintenanceProgress,
    CurrentRequestWork,
    TransactionMetadata,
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
    /// Whether the built-in safety policy signs the statements of this read.
    pub guarded: bool,
    /// The most that one capture may cost. A caller can only ask for less.
    pub limit: CollectionBudget,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
    statements: fn(&Self, u32) -> Result<Vec<String>>,
}

impl Registration {
    /// Every statement that the read can send to a server of this version, in the order of their first use.
    /// Object names and extension columns are examples, and another budget changes only the numbers.
    pub fn statements(&self, version: u32) -> Result<Vec<String>> {
        (self.statements)(self, version)
    }

    /// What the built-in safety policy signs: the statements, and the settings that one of them may name.
    pub fn guarded_templates(&self) -> Result<Vec<String>> {
        if !self.guarded {
            return Err(native::invalid());
        }
        let mut templates = self.statements(TESTED_MAJOR * 10_000)?;
        if matches!(self.route, Route::Snapshot(Settings)) {
            templates.extend(crate::settings::SELECTED.names().map(str::to_owned));
        }
        Ok(templates)
    }
}

macro_rules! recipes {
    (@row $id:literal, $version:literal, $purpose:ident, $subject:expr, [$($route:tt)+], $guarded:literal, $limit:expr, $rights:expr, $statements:expr) => {
        Registration {
            id: $id, version: $version, purpose: RecipePurpose::$purpose, subject: $subject, route: $($route)+,
            guarded: $guarded, limit: $limit, rights: $rights, statements: $statements,
        }
    };
    ($($id:literal, $version:literal, $purpose:ident, $subject:expr, [$($route:tt)+] $(or [$($also:tt)+])?, $guarded:literal, $limit:expr, $rights:expr, $statements:expr;)+) => {
        pub const REGISTRATIONS: &[Registration] =
            &[$(recipes!(@row $id, $version, $purpose, $subject, [$($route)+], $guarded, $limit, $rights, $statements)),+];

        impl Route {
            /// The row of this read. A read without one does not compile.
            pub fn declared(self) -> &'static Registration {
                match self {
                    $($($route)+ $(| $($also)+)? => const {
                        &recipes!(@row $id, $version, $purpose, $subject, [$($route)+], $guarded, $limit, $rights, $statements)
                    }),+
                }
            }
        }
    };
}

const PAGES: CollectionBudget = CollectionBudget::upper_limits();

// Recipe ID and version, purpose, subject, read, whether the built-in safety policy covers it, budget, rights, statements.
recipes! {
    "postgres.readable-secondary-recovery", 1, Investigation, Database, [Route::ReadableSecondaryRecovery], true, native::readable_secondary_recovery::acquire::LIMIT, ALL_STATS, statements::recovery;
    "postgres.transaction-metadata", 2, Investigation, Database, [Route::TransactionMetadata], true, native::transaction_metadata::LIMIT, ALL_STATS, statements::transactions;
    "postgres.timescale-jobs", 5, Investigation, Database, [Route::Jobs], false, native::jobs::LIMIT, native::jobs::RIGHTS, native::jobs::statements;
    "postgres.activity", 5, Baseline, Database, [Route::Activity], true, activity::LIMIT, ALL_STATS, statements::activity;
    "postgres.maintenance-progress", 2, Investigation, Database, [Route::MaintenanceProgress], true, progress::LIMIT, ALL_STATS, statements::maintenance;
    "postgres.current-request-work", 2, Investigation, Database, [Route::CurrentRequestWork], true, progress::CURRENT_WORK_LIMIT, ALL_STATS, statements::current_work;
    "postgres.blocking", 5, Investigation, Database, [Route::Blocking], true, native::activity::blocking::capture::LIMIT, ALL_STATS, statements::blocking;
    "postgres.statement-counters", 3, Baseline, Database, [Route::Snapshot(Statements)], true, paged::STATEMENTS_LIMIT, ALL_STATS, paged::statements;
    "postgres.statement-definitions", 2, Investigation, Database, [Route::Snapshot(Definitions)], false, paged::DEFINITIONS_LIMIT, ALL_STATS, paged::statements;
    "postgres.operational", 2, Baseline, Database, [Route::Snapshot(Operational)], false, PAGES, OPEN, paged::statements;
    "postgres.instance-operational", 1, Baseline, Shared(Instance), [Route::Snapshot(InstanceOperational)], false, PAGES, ALL_STATS, paged::statements;
    "postgres.settings", 2, Baseline, Database, [Route::Snapshot(Settings)], true, paged::SETTINGS_LIMIT, OPEN, paged::statements;
    "postgres.tables", 3, Baseline, Database, [Route::Snapshot(Tables)], false, PAGES, OPEN, paged::statements;
    "postgres.indexes", 1, Baseline, Database, [Route::Snapshot(Indexes)], false, PAGES, OPEN, paged::statements;
    "postgres.replication", 1, Baseline, Database, [Route::Snapshot(Replication)], false, PAGES, ALL_STATS, paged::statements;
    "postgres.sequences", 1, Baseline, Database, [Route::Snapshot(Sequences)], false, PAGES, TABLES, paged::statements;
    "postgres.cleanup", 1, Baseline, Database, [Route::Snapshot(Cleanup)], false, PAGES, ALL_STATS, paged::statements;
    "postgres.columns", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Columns))], false, PAGES, OPEN, paged::statements;
    "postgres.foreign-keys", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::ForeignKeys))], false, PAGES, OPEN, paged::statements;
    // Only a scan asks for the unvalidated constraints alone.
    "postgres.check-constraints", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Checks))]
        or [Route::Snapshot(Catalog(Kind::UnvalidatedChecks | Kind::UnvalidatedConstraints))], false, PAGES, OPEN, paged::statements;
    "postgres.objects", 2, Investigation, Database, [Route::Snapshot(Catalog(Kind::Objects))], false, PAGES, OPEN, paged::statements;
    "postgres.triggers", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Triggers))], false, PAGES, OPEN, paged::statements;
    "postgres.partitions", 2, Investigation, Database, [Route::Snapshot(Catalog(Kind::Partitions))], false, PAGES, OPEN, paged::statements;
    "postgres.statistics", 1, Investigation, Database, [Route::Snapshot(Catalog(Kind::Statistics))], false, PAGES, TABLES, paged::statements;
}

/// What the login needs for the read with this ID.
pub fn rights_of(recipe: &str) -> &'static [DeclaredRight] {
    REGISTRATIONS.iter().find(|read| read.id == recipe).map_or(&[], |read| read.rights)
}
