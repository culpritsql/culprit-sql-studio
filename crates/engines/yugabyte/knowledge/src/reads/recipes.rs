//! Every bounded YSQL read, in one table. Listing, admission and dispatch use the same row.
//! It says how far the budget can reach and which statements the read sends.
use super::{activity, operational, paged, progress};
use crate::{
    paged_capture::{
        PageRead::{self, Definitions, Plans, Schema, Statements},
        SchemaRead::{Catalog, Indexes, Settings, Tables},
    },
    probe::{BACKEND_PID_SQL, LOCAL_NODE_SQL, Probe, probe_sql},
};
use culprit_model::Result;
use culprit_protocol::{CatalogDefinitionKind as Kind, CollectionBudget, RecipePurpose};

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
    (@row $id:literal, $version:literal, $purpose:ident, [$($route:tt)+], $limit:expr, $statements:expr) => {
        Registration {
            id: $id, version: $version, purpose: RecipePurpose::$purpose, route: $($route)+,
            limit: $limit, statements: $statements,
        }
    };
    ($($id:literal, $version:literal, $purpose:ident, [$($route:tt)+] $(or [$($also:tt)+])?, $limit:expr, $statements:expr;)+) => {
        pub const REGISTRATIONS: &[Registration] =
            &[$(reads!(@row $id, $version, $purpose, [$($route)+], $limit, $statements)),+];

        impl Route {
            /// The row of this read. A read without one does not compile.
            pub fn declared(self) -> &'static Registration {
                match self {
                    $($($route)+ $(| $($also)+)? => const {
                        &reads!(@row $id, $version, $purpose, [$($route)+], $limit, $statements)
                    }),+
                }
            }
        }
    };
}

const PAGES: CollectionBudget = CollectionBudget::upper_limits();

// Recipe ID and version, purpose, read, budget, statements.
reads! {
    "yugabyte.activity", 2, Baseline, [Route::Activity], activity::LIMIT, activity::statements;
    "yugabyte.maintenance-progress", 2, Investigation, [Route::MaintenanceProgress], progress::LIMIT, progress::statements;
    "yugabyte.operational", 2, Baseline, [Route::Operational], PAGES, operational::statements;
    "yugabyte.statement-counters", 1, Baseline, [Route::Snapshot(Statements)], PAGES, paged::statements;
    "yugabyte.statement-definitions", 1, Investigation, [Route::Snapshot(Definitions)], PAGES, paged::statements;
    "yugabyte.retained-plans", 1, Investigation, [Route::Snapshot(Plans)], PAGES, paged::statements;
    "yugabyte.settings", 1, Baseline, [Route::Snapshot(Schema(Settings))], PAGES, paged::statements;
    "yugabyte.tables", 1, Baseline, [Route::Snapshot(Schema(Tables))], PAGES, paged::statements;
    "yugabyte.indexes", 1, Baseline, [Route::Snapshot(Schema(Indexes))], PAGES, paged::statements;
    "yugabyte.columns", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Columns)))], PAGES, paged::statements;
    "yugabyte.foreign-keys", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::ForeignKeys)))], PAGES, paged::statements;
    // Only a scan asks for the unvalidated constraints alone.
    "yugabyte.check-constraints", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Checks)))]
        or [Route::Snapshot(Schema(Catalog(Kind::UnvalidatedChecks | Kind::UnvalidatedConstraints)))], PAGES, paged::statements;
    "yugabyte.objects", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Objects)))], PAGES, paged::statements;
    "yugabyte.triggers", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Triggers)))], PAGES, paged::statements;
    "yugabyte.partitions", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Partitions)))], PAGES, paged::statements;
    "yugabyte.statistics", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Statistics)))], PAGES, paged::statements;
}
