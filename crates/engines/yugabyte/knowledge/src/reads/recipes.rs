//! Every bounded YSQL read, in one table. Listing, admission and dispatch use the same row.
//! It says how far the budget can reach and which statements the read sends.
use super::{activity, operational, paged, progress};
use crate::family::rights::{ALL_STATS, OPEN, TABLES};
use crate::{
    paged_capture::{
        PageRead::{self, Definitions, Plans, Schema, Statements},
        SchemaRead::{Catalog, Indexes, Settings, Tables},
    },
    probe::{BACKEND_PID_SQL, LOCAL_NODE_SQL, Probe, probe_sql},
};
use culprit_model::{Result, error::DeclaredRight};
use culprit_protocol::{
    CatalogDefinitionKind as Kind, CollectionBudget, RecipePurpose,
    recipes::{DeclaredReads, rights_among},
};

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub enum Route {
    Activity,
    MaintenanceProgress,
    Operational,
    Snapshot(PageRead),
}

pub struct Registration {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub route: Route,
    /// The most that one capture may cost. A caller can only ask for less.
    pub limit: CollectionBudget,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
    statements: fn(&Self, &Probe) -> Result<Vec<String>>,
}

impl Registration {
    /// Every statement that the read can send to the server that this probe describes.
    /// Each capture identifies the server and its own connection before and after it reads.
    pub fn statements(&self, server: &Probe) -> Result<Vec<String>> {
        let mut statements = vec![probe_sql(), LOCAL_NODE_SQL.into(), BACKEND_PID_SQL.into()];
        statements.extend((self.statements)(self, server)?);
        Ok(statements)
    }
}

macro_rules! reads {
    (@row $id:literal, $version:literal, $purpose:ident, [$($route:tt)+], $limit:expr, $rights:expr, $statements:expr) => {
        Registration {
            id: $id, version: $version, purpose: RecipePurpose::$purpose, route: $($route)+,
            limit: $limit, rights: $rights, statements: $statements,
        }
    };
    ($($id:literal, $version:literal, $purpose:ident, [$($route:tt)+] $(or [$($also:tt)+])?, $limit:expr, $rights:expr, $statements:expr;)+) => {
        pub const REGISTRATIONS: &[Registration] =
            &[$(reads!(@row $id, $version, $purpose, [$($route)+], $limit, $rights, $statements)),+];

        impl Route {
            /// The row of this read. A read without one does not compile.
            pub fn declared(self) -> &'static Registration {
                match self {
                    $($($route)+ $(| $($also)+)? => const {
                        &reads!(@row $id, $version, $purpose, [$($route)+], $limit, $rights, $statements)
                    }),+
                }
            }
        }
    };
}

const PAGES: CollectionBudget = CollectionBudget::upper_limits();

/// What other logins do on the node, and what only an administrator of the cluster sees: the CPU and memory of the hosts, or
/// who waits for whom. Each right opens its own part.
const STATS_AND_CLUSTER: &[DeclaredRight] = &[DeclaredRight::everywhere("pg_read_all_stats + yb_db_admin")];

// Recipe ID and version, purpose, read, budget, rights, statements.
reads! {
    "yugabyte.activity", 7, Baseline, [Route::Activity], activity::LIMIT, STATS_AND_CLUSTER, activity::statements;
    "yugabyte.maintenance-progress", 2, Investigation, [Route::MaintenanceProgress], progress::LIMIT, ALL_STATS, progress::statements;
    "yugabyte.operational", 3, Baseline, [Route::Operational], PAGES, STATS_AND_CLUSTER, operational::statements;
    "yugabyte.statement-counters", 4, Baseline, [Route::Snapshot(Statements)], paged::STATEMENTS_LIMIT, ALL_STATS, paged::statements;
    "yugabyte.statement-definitions", 1, Investigation, [Route::Snapshot(Definitions)], PAGES, ALL_STATS, paged::statements;
    "yugabyte.retained-plans", 1, Investigation, [Route::Snapshot(Plans)], PAGES, ALL_STATS, paged::statements;
    "yugabyte.settings", 2, Baseline, [Route::Snapshot(Schema(Settings))], PAGES, OPEN, paged::statements;
    "yugabyte.tables", 1, Baseline, [Route::Snapshot(Schema(Tables))], PAGES, OPEN, paged::statements;
    "yugabyte.indexes", 1, Baseline, [Route::Snapshot(Schema(Indexes))], PAGES, OPEN, paged::statements;
    "yugabyte.columns", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Columns)))], PAGES, OPEN, paged::statements;
    "yugabyte.foreign-keys", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::ForeignKeys)))], PAGES, OPEN, paged::statements;
    // Only a scan asks for the unvalidated constraints alone.
    "yugabyte.check-constraints", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Checks)))]
        or [Route::Snapshot(Schema(Catalog(Kind::UnvalidatedChecks | Kind::UnvalidatedConstraints)))], PAGES, OPEN, paged::statements;
    "yugabyte.objects", 2, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Objects)))], PAGES, OPEN, paged::statements;
    "yugabyte.triggers", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Triggers)))], PAGES, OPEN, paged::statements;
    "yugabyte.partitions", 2, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Partitions)))], PAGES, OPEN, paged::statements;
    "yugabyte.statistics", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Statistics)))], PAGES, TABLES, paged::statements;
}

/// What a host registers for YugabyteDB.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: crate::scan_sources::ALL,
    rights: |recipe| rights_among(REGISTRATIONS.iter().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};
