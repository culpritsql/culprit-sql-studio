//! Every bounded YSQL read, in one table. Listing, admission and dispatch use the same row.
//! It says how far the budget can reach and which statements the read sends.
use super::{
    activity,
    native::{self, node_work},
    operational, paged, progress,
};
use crate::family::rights::{ALL_STATS, OPEN, TABLES};
use crate::{
    paged_capture::{
        PageRead::{self, Definitions, Plans, Schema, Statements},
        SchemaRead::{Catalog, Indexes, Settings, Tables},
    },
    probe::{AshRequests, BACKEND_PID_SQL, Identity, Probe, identity_sql, probe_sql},
};
use culprit_model::{Result, error::DeclaredRight, releases::Release};
use culprit_protocol::{
    CatalogDefinitionKind as Kind, CollectionBudget, RecipePurpose,
    recipes::{DeclaredReads, SentByRead, rights_among},
};

#[cfg(test)]
mod tests;

pub use culprit_model::releases::Releases;

/// It brought the views of the whole cluster.
const NEWEST: Release = Release { name: "2026.1", numbers: &[2026, 1] };
/// The releases that the statements are written for, the oldest first. A later one gets those of the last. The live jobs
/// start a server and a cluster of each. https://docs.yugabyte.com/stable/releases/ybdb-releases/
pub const RELEASES: &[Release] = &[Release { name: "2025.2", numbers: &[2025, 2] }, NEWEST];
/// The version of PostgreSQL that all of them say they are.
const COMPATIBILITY: u32 = 150_012;

/// The releases on which the built-in safety policy covers the read with this ID. An unknown read is covered on none.
pub fn approved(recipe: &str) -> Releases {
    REGISTRATIONS.iter().find(|read| read.id == recipe).map_or(Releases::NONE, |read| read.approved)
}

/// Refuse a node that the approval doesn't cover. A read that a person starts has no approval and goes to every node.
pub(super) fn check_release(approved: Option<Releases>, version: &str) -> Result<()> {
    // "2026.1.2.0-b0" is a build of 2026.1.
    let series: Vec<_> = version.split('.').map_while(|part| part.parse().ok()).take(2).collect();
    approved.map_or(Ok(()), |approved| approved.admit("YugabyteDB", RELEASES, &series))
}

/// A node of this release that has every instrument. The names in it are examples.
fn example(release: &Release) -> Probe {
    Probe {
        identity: Identity {
            now: "2000-01-01T00:00:00Z".into(),
            started: Some("2000-01-01T00:00:00Z".into()),
            version: release.name.into(),
            compatibility: COMPATIBILITY,
            database: "database".into(),
            oid: 1,
            statement_role: None,
        },
        node: Some("00000000000000000000000000000001".into()),
        cluster: false,
        global: false,
        has_global_views: Releases::Since(NEWEST).covers(release.numbers),
        statements: true,
        statement_schema: Some("public".into()),
        statement_info: true,
        metrics: true,
        rpc_metrics: true,
        ash_requests: AshRequests::WithSession,
    }
}

#[derive(Clone, Copy)]
pub enum Route {
    Activity,
    MaintenanceProgress,
    NodeWork,
    Operational,
    Snapshot(PageRead),
}

#[derive(Clone)]
pub struct Registration {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub route: Route,
    /// The releases on which the built-in safety policy covers this read. It signs the statements of each one that is known.
    pub approved: Releases,
    /// The most that one capture may cost. A caller can only ask for less.
    pub limit: CollectionBudget,
    /// What the login needs. A refusal names it.
    pub rights: &'static [DeclaredRight],
    statements: fn(&Self, &Probe) -> Result<Vec<String>>,
}

impl Registration {
    /// Every statement that the read can send to the server that this probe describes.
    /// Each capture identifies the server and its own connection before and after it reads. A poll does it more cheaply.
    pub fn statements(&self, server: &Probe) -> Result<Vec<String>> {
        let mut statements = match self.route {
            Route::Activity => vec![identity_sql(server.own_node())],
            _ => vec![probe_sql(), server.own_node().sql(), BACKEND_PID_SQL.into()],
        };
        statements.extend((self.statements)(self, server)?);
        Ok(statements)
    }

    /// Whether the built-in safety policy covers this read on some release.
    pub fn is_guarded(&self) -> bool {
        !self.approved.is_empty()
    }

    /// What the built-in safety policy signs.
    pub fn guarded_templates(&self) -> Result<Vec<String>> {
        if !self.is_guarded() {
            return Err(native::invalid());
        }
        let mut templates = Vec::new();
        for release in self.approved.among(RELEASES) {
            for statement in self.statements(&example(release))? {
                if !templates.contains(&statement) {
                    templates.push(statement);
                }
            }
        }
        Ok(templates)
    }
}

pub(crate) fn sent() -> Result<Vec<SentByRead>> {
    let sent = |read: &Registration| {
        let releases = RELEASES.iter().map(|release| read.statements(&example(release)));
        Ok(SentByRead { id: read.id, statements: releases.collect::<Result<Vec<_>>>()?.concat() })
    };
    REGISTRATIONS.iter().map(sent).collect()
}

macro_rules! reads {
    (@row $id:literal, $version:literal, $purpose:ident, [$($route:tt)+], $approved:expr, $limit:expr, $rights:expr, $statements:expr) => {
        Registration {
            id: $id, version: $version, purpose: RecipePurpose::$purpose, route: $($route)+, approved: $approved,
            limit: $limit, rights: $rights, statements: $statements,
        }
    };
    ($($id:literal, $version:literal, $purpose:ident, [$($route:tt)+] $(or [$($also:tt)+])?, $approved:expr, $limit:expr, $rights:expr, $statements:expr;)+) => {
        pub const REGISTRATIONS: &[Registration] =
            &[$(reads!(@row $id, $version, $purpose, [$($route)+], $approved, $limit, $rights, $statements)),+];

        impl Route {
            /// The row of this read. A read without one does not compile.
            pub fn declared(self) -> &'static Registration {
                match self {
                    $($($route)+ $(| $($also)+)? => const {
                        &reads!(@row $id, $version, $purpose, [$($route)+], $approved, $limit, $rights, $statements)
                    }),+
                }
            }
        }
    };
}

const PAGES: CollectionBudget = CollectionBudget::upper_limits();
/// A read that the collector starts by itself gives up early, so a slow node keeps its capacity for its own work.
pub(super) const TELEMETRY: CollectionBudget =
    CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms: 5_000, ..CollectionBudget::ordinary_read() };

/// What other logins do on the node, and what only an administrator of the cluster sees: the CPU and memory of the hosts, or
/// who waits for whom. Each right opens its own part.
const STATS_AND_CLUSTER: &[DeclaredRight] = &[DeclaredRight::everywhere("pg_read_all_stats + yb_db_admin")];

// Recipe ID and version, purpose, read, the releases that the built-in safety policy covers, budget, rights, statements.
reads! {
    "yugabyte.activity", 9, Baseline, [Route::Activity], Releases::Every, activity::LIMIT, STATS_AND_CLUSTER, activity::statements;
    "yugabyte.maintenance-progress", 2, Investigation, [Route::MaintenanceProgress], Releases::NONE, progress::LIMIT, ALL_STATS, progress::statements;
    "yugabyte.node-work", 1, Investigation, [Route::NodeWork], Releases::Every, node_work::LIMIT, ALL_STATS, node_work::statements;
    "yugabyte.operational", 5, Baseline, [Route::Operational], Releases::Every, operational::LIMIT, STATS_AND_CLUSTER, operational::statements;
    "yugabyte.statement-counters", 5, Baseline, [Route::Snapshot(Statements)], Releases::Every, paged::STATEMENTS_LIMIT, ALL_STATS, paged::statements;
    "yugabyte.statement-definitions", 1, Investigation, [Route::Snapshot(Definitions)], Releases::NONE, PAGES, ALL_STATS, paged::statements;
    "yugabyte.retained-plans", 1, Investigation, [Route::Snapshot(Plans)], Releases::NONE, PAGES, ALL_STATS, paged::statements;
    "yugabyte.settings", 2, Baseline, [Route::Snapshot(Schema(Settings))], Releases::NONE, PAGES, OPEN, paged::statements;
    "yugabyte.tables", 2, Baseline, [Route::Snapshot(Schema(Tables))], Releases::Every, paged::CATALOG_LIMIT, OPEN, paged::statements;
    "yugabyte.indexes", 3, Baseline, [Route::Snapshot(Schema(Indexes))], Releases::Every, paged::INDEXES_LIMIT, OPEN, paged::statements;
    "yugabyte.columns", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Columns)))], Releases::NONE, PAGES, OPEN, paged::statements;
    "yugabyte.foreign-keys", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::ForeignKeys)))], Releases::NONE, PAGES, OPEN, paged::statements;
    // Only a scan asks for the unvalidated constraints alone.
    "yugabyte.check-constraints", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Checks)))]
        or [Route::Snapshot(Schema(Catalog(Kind::UnvalidatedChecks | Kind::UnvalidatedConstraints)))], Releases::NONE, PAGES, OPEN, paged::statements;
    "yugabyte.objects", 2, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Objects)))], Releases::NONE, PAGES, OPEN, paged::statements;
    "yugabyte.triggers", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Triggers)))], Releases::NONE, PAGES, OPEN, paged::statements;
    "yugabyte.partitions", 2, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Partitions)))], Releases::NONE, PAGES, OPEN, paged::statements;
    "yugabyte.statistics", 1, Investigation, [Route::Snapshot(Schema(Catalog(Kind::Statistics)))], Releases::NONE, PAGES, TABLES, paged::statements;
}

/// What a host registers for YugabyteDB.
pub const DECLARED_READS: DeclaredReads = DeclaredReads {
    sources: crate::scan_sources::ALL,
    rights: |recipe| rights_among(REGISTRATIONS.iter().map(|read| (read.id, read.rights)), recipe),
    questions: crate::questions::QUESTIONS,
};
