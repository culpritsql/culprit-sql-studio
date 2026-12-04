//! Culprit's checks, and the pipeline that turns a snapshot into a report.
//!
//! - [`pipeline`]: the stages in order (prepare, detect, refine, rank) and how to extend them. Start here.
//! - [`all`]: every built-in check. A check looks for one kind of problem: an `<name>_info()` describing it and
//!   `<name>(&Snapshot)` returning findings, registered below.
//! - `refine`: rules over every check's findings (one cause, one finding; statements that are history).
//! - The other modules are the checks, grouped by what they look at, and the views built from a report (dashboard,
//!   digest, index advice, drift, agent brief).

mod checks;
pub mod evidence;
pub mod pipeline;
mod plugin_scan;
mod portable;
#[cfg(test)]
#[path = "test_fixtures/postgres_settings_fixture.rs"]
mod postgres_settings_fixture;
#[cfg(test)]
mod provenance_tests;
mod refine;
#[cfg(test)]
#[path = "test_fixtures/retention_fixture.rs"]
mod retention_fixture;
#[cfg(test)]
#[path = "test_fixtures/statement_grant_fixture.rs"]
mod statement_grant_fixture;
mod summary;
pub(crate) mod support;
mod views;

// Each area by its own name, wherever it lives: `crate::queries`, `culprit_checks::dashboard`.
pub use checks::tuning;
pub(crate) use checks::{config, deadlocks, index_health, indexes, pressure, queries, signals};
pub(crate) use views::{advisor, brief};
pub use views::{
    backup_history, cache_entry_memory, cdc, change_feed, cleanup, columnstore_rowgroups, compilation,
    compiler_admission, completed_spills, configured_log_rates, connection_outcomes, counter_ratios,
    current_execution_profile, current_request_work, database_properties, focused_blocking, full_text_populations,
    history_diff, hyperscale_log_components, instance_resources, jobs, maintenance, maintenance_blocking,
    maintenance_progress, memory_clerks, memory_failures, native_failures, page_server_reads, page_waits,
    performance_counters, query_runtime_fragments, query_store_definitions, query_wait_fragments, replication,
    request_memory, runtime_distributions, session_census, session_memory, source_overhead, statement_grants,
    statement_work, storage, suspect_pages, table_catalog, table_full_text, table_memory, table_temporal, task_space,
    tempdb_metadata_memory, temporary_work, wait_counters, waits, worker_starvation,
};

use std::sync::Arc;

use culprit_core::{Check, Report, SnapshotDraft as Snapshot};
use culprit_model::finding::{CheckInfo, LockedCheck};
use culprit_model::{Capability, ServerInfo};

pub use advisor::index_advice_in;
pub use brief::{
    TOTAL_WAIT_METRICS, agent_brief_in, finding_step_in, finding_step_share_in, gone_after_rescan, metric_text,
    query_share,
};
pub use dashboard::dashboard_in;
pub use digest::{digest_in, digest_since_in};
pub use drift::drift_in;
pub use pipeline::{Pipeline, Prepare, Refine};
pub use plugin_scan::{analyze, open_scan, rank_findings};
pub use portable::{analyze_portable_snapshot, grade_portable_dashboard};
pub(crate) use refine::{all_stopped, query_is_history, query_stopped, ran_once, without_database};
pub use summary::summarize_in;
use views::digest;
pub use views::plan_advice::annotate_admitted_plans as annotate_plans_in;
pub use views::plan_advice::{present_retained_plan_in, query_plan_insights_in};
pub use views::sql_lint::{apply_sql_fixes_in, lint_sql_in};
pub use views::{dashboard, drift};

/// Every built-in check: each area's own list (`checks::AREAS`), in the order they run.
pub fn all() -> Vec<Box<dyn Check>> {
    checks::AREAS.iter().flat_map(|area| area.iter()).map(|c| Box::new(Registered(*c)) as Box<dyn Check>).collect()
}

/// A built-in check as the pipeline holds checks: owned, like one an embedding application plugs in.
struct Registered(&'static dyn Check);

impl Check for Registered {
    fn info_in(&self, engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
        self.0.info_in(engines)
    }

    fn version(&self) -> Option<&str> {
        self.0.version()
    }

    fn run_in(
        &self,
        snapshot: &Snapshot,
        engine: culprit_core::EngineAccess,
        plans: culprit_core::CheckPlans<'_>,
    ) -> Vec<culprit_core::Finding> {
        self.0.run_in(snapshot, engine, plans)
    }

    fn evidence_in(&self, snapshot: &Snapshot, engine: culprit_core::EngineAccess) -> culprit_core::CheckEvidence {
        self.0.evidence_in(snapshot, engine)
    }
}

pub fn pipeline_in(extra: &[Arc<dyn Check>], roster: &culprit_core::Roster) -> Pipeline {
    let engines = culprit_core::CheckEngines::Admitted(roster);
    extra.iter().fold(Pipeline::builtin(), |pipeline, check| pipeline.with_check_in(check.clone(), engines))
}

pub fn infos_in(extra: &[Arc<dyn Check>], roster: &culprit_core::Roster) -> Vec<CheckInfo> {
    let engines = culprit_core::CheckEngines::Admitted(roster);
    pipeline_in(extra, roster).checks().iter().map(|check| check.info_in(engines)).collect()
}

pub fn locked_in(server: &ServerInfo, extra: &[Arc<dyn Check>], roster: &culprit_core::Roster) -> Vec<LockedCheck> {
    infos_in(extra, roster)
        .into_iter()
        .filter(|info| info.engines.contains(&server.engine))
        .filter_map(|info| {
            let missing = missing_for(&info, server);
            (!missing.is_empty()).then_some(LockedCheck { check: info, missing })
        })
        .collect()
}

fn missing_for(info: &CheckInfo, server: &ServerInfo) -> Vec<Capability> {
    info.requires.iter().copied().filter(|c| !server.has(*c)).collect()
}

pub fn analyze_admitted(
    snapshot: Snapshot,
    extra: &[Arc<dyn Check>],
    roster: &culprit_core::Roster,
    engine: culprit_core::ResolvedEngine,
) -> culprit_core::Result<Report> {
    Pipeline::analyze_admitted(snapshot, extra, roster, engine)
}

#[cfg(test)]
fn test_engine_access(snapshot: &Snapshot) -> culprit_core::EngineAccess {
    test_access(&snapshot.server.engine)
}

#[cfg(test)]
fn test_access(id: &culprit_core::EngineId) -> culprit_core::EngineAccess {
    let owner = culprit_portable_roster::builtin_roster().resolve(id).unwrap();
    culprit_core::EngineAccess::admitted(owner)
}

pub use views::group_replication;

pub use views::galera;

pub use views::pool_settings;

pub use views::managed_instance_resources;

pub use views::index_configuration;

pub use views::indexed_views;

pub use views::commit_pipeline;
pub use views::incident_history;
pub use views::output_grant_retention;
pub use views::provider_acquisition;
pub use views::transaction_metadata;

pub use views::readable_secondary_recovery;

#[cfg(test)]
fn assert_refused_plan_is_absent(
    snapshot: &mut Snapshot,
    check: &dyn culprit_core::Check,
    query: usize,
) -> Vec<culprit_core::Finding> {
    let owner = snapshot.server.engine.clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&owner)).unwrap();
    let access = culprit_core::EngineAccess::admitted(roster.require(&owner).unwrap());
    let plans = culprit_core::CheckEngines::Admitted(&roster).plans();
    assert!(plans.plan_view(snapshot.queries()[query].plan.as_ref().unwrap()).is_err());
    let refused = check.run_in(snapshot, access, plans);
    snapshot.workload.as_mut().unwrap().queries[query].plan = None;
    let absent = check.run_in(snapshot, access, plans);
    assert_eq!(serde_json::to_value(refused).unwrap(), serde_json::to_value(&absent).unwrap());
    absent
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{CheckEngines, EngineAccess, ResolvedReport, ResolvedSnapshot};
    use culprit_model::EngineRefusal;

    #[test]
    fn pipeline_and_views_execute_across_all_engines() {
        let fixtures = [
            (culprit_core::engine_ids::MSSQL, include_str!("../../../fixtures/mssql-demo.json")),
            (culprit_core::engine_ids::POSTGRES, include_str!("../../../fixtures/postgres-demo.json")),
            (culprit_core::engine_ids::YUGABYTE, include_str!("../../../fixtures/yugabyte-demo.json")),
            (culprit_core::engine_ids::MYSQL, include_str!("../../../fixtures/mysql-demo.json")),
            (culprit_core::engine_ids::SQLITE, include_str!("../../../fixtures/sqlite-demo.json")),
            (culprit_core::engine_ids::CLICKHOUSE, include_str!("../../../fixtures/clickhouse-demo.json")),
        ];
        let builtins = culprit_portable_roster::builtin_roster();
        assert_eq!(
            fixtures.each_ref().map(|(engine, _)| engine.clone()).as_slice(),
            builtins.engines().map(|owner| owner.id()).collect::<Vec<_>>(),
        );
        for (engine, fixture) in fixtures {
            let snapshot: Snapshot = serde_json::from_str(fixture).expect("fixture is a snapshot");
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let owner = roster.require(&engine).unwrap();
            let access = EngineAccess::admitted(owner);
            let plans = CheckEngines::Admitted(&roster).plans();
            let report = analyze_admitted(snapshot, &[], &roster, owner).unwrap();
            assert_eq!(report.snapshot.server.engine, engine);
            let _ = dashboard_in(&report, access, plans).unwrap();
            let _ = index_advice_in(&report, access, plans).unwrap();
            let _ = waits::explain_in(&report.snapshot, access);
            let _ = digest_in(&report, None, 5, 5, access, plans).unwrap();
            if let Some(finding) = report.findings.first() {
                let admitted = ResolvedReport::resolve(&report, &roster).unwrap();
                let _ = agent_brief_in(&admitted, finding).unwrap();
            }
            let _ = lint_sql_in(
                &report.snapshot,
                "CREATE INDEX idx_orders_customer ON orders (customer_id);",
                access,
                plans,
            )
            .unwrap();
        }
    }

    #[test]
    fn a_relabelled_postgres_snapshot_is_not_valid_under_any_other_owner() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        for id in [
            culprit_core::engine_ids::MSSQL,
            culprit_core::engine_ids::YUGABYTE,
            culprit_core::engine_ids::MYSQL,
            culprit_core::engine_ids::SQLITE,
            culprit_core::engine_ids::CLICKHOUSE,
        ] {
            let mut relabelled = snapshot.clone();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
            let owner = roster.require(&id).unwrap();
            relabelled.server.engine = id.clone();
            relabelled.server.product = owner.label().into();
            assert_eq!(
                ResolvedSnapshot::resolve(&relabelled, &roster).err(),
                Some(EngineRefusal::InvalidSource),
                "{id:?}"
            );
        }
    }
}

#[cfg(test)]
mod plan_fixture;

#[path = "mssql/plan_capture/mod.rs"]
pub mod mssql_plan_capture;
pub mod plan_catalog;
pub mod plan_presentation;
mod plan_rule_labels;
pub mod plan_runs;
