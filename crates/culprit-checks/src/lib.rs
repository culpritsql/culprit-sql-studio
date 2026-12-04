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
#[cfg(test)]
#[path = "../tests/postgres_settings_fixture.rs"]
mod postgres_settings_fixture;
#[cfg(test)]
mod provenance_tests;
mod refine;
#[cfg(test)]
#[path = "../tests/retention_fixture.rs"]
mod retention_fixture;
#[cfg(test)]
#[path = "../tests/statement_grant_fixture.rs"]
mod statement_grant_fixture;
mod summary;
pub(crate) mod support;
mod views;

// Each area by its own name, wherever it lives: `crate::queries`, `culprit_checks::dashboard`.
pub use checks::tuning;
pub(crate) use checks::{config, deadlocks, index_health, indexes, pressure, queries, signals};
pub(crate) use views::{advisor, brief, digest};
pub use views::{
    backup_history, cache_entry_memory, cdc, change_feed, cleanup, columnstore_rowgroups, compilation,
    compiler_admission, completed_spills, configured_log_rates, connection_outcomes, counter_ratios,
    current_execution_profile, current_request_work, dashboard, database_properties, drift, focused_blocking,
    full_text_populations, history_diff, hyperscale_log_components, instance_resources, jobs, maintenance,
    maintenance_blocking, maintenance_progress, memory_clerks, memory_failures, native_failures, page_server_reads,
    page_waits, performance_counters, query_runtime_fragments, query_store_definitions, query_wait_fragments,
    replication, request_memory, runtime_distributions, session_census, session_memory, source_overhead,
    statement_grants, statement_work, storage, suspect_pages, table_catalog, table_full_text, table_memory,
    table_temporal, task_space, tempdb_metadata_memory, temporary_work, wait_counters, waits, worker_starvation,
};

use std::sync::Arc;

use culprit_core::{Capability, Check, CheckInfo, LockedCheck, Report, ServerInfo, Snapshot};

pub use advisor::{index_advice, index_advice_in};
pub use brief::{
    TOTAL_WAIT_METRICS, agent_brief, agent_brief_in, finding_step, finding_step_in, finding_step_share,
    finding_step_share_in, gone_after_rescan, metric_text, query_share,
};
pub use dashboard::{dashboard, dashboard_in};
pub use digest::{digest, digest_in, digest_since, digest_since_in};
pub use drift::{drift, drift_in};
pub use pipeline::{Pipeline, Prepare, Refine};
pub(crate) use refine::{all_stopped, query_is_history, query_stopped, ran_once, without_database};
pub use summary::{summarize, summarize_in};
pub use views::plan_advice::annotate_admitted_plans as annotate_plans_in;
pub use views::plan_advice::{
    annotate_plans, present_retained_plan, present_retained_plan_in, query_plan_insights, query_plan_insights_in,
};
pub use views::sql_lint::{apply_sql_fixes, apply_sql_fixes_in, lint_sql, lint_sql_in};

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

pub fn infos() -> Vec<CheckInfo> {
    infos_with(&[])
}

/// The same built-in pipeline used by scans, with the embedding application's additional checks.
pub fn pipeline_with(extra: &[Arc<dyn Check>]) -> Pipeline {
    extra.iter().fold(Pipeline::builtin(), |pipeline, check| pipeline.with_check(check.clone()))
}

/// Every check's metadata, including plugged-in ones. A plugged-in check whose id is already taken is ignored.
pub fn infos_with(extra: &[Arc<dyn Check>]) -> Vec<CheckInfo> {
    pipeline_with(extra).checks().iter().map(|c| c.info()).collect()
}

fn missing_for(info: &CheckInfo, server: &ServerInfo) -> Vec<Capability> {
    info.requires.iter().copied().filter(|c| !server.has(*c)).collect()
}

/// Checks that apply to this engine but can't run with what this login can see.
pub fn locked(server: &ServerInfo) -> Vec<LockedCheck> {
    locked_with(server, &[])
}

pub fn locked_with(server: &ServerInfo, extra: &[Arc<dyn Check>]) -> Vec<LockedCheck> {
    infos_with(extra)
        .into_iter()
        .filter(|info| info.engines.contains(&server.engine))
        .filter_map(|info| {
            let missing = missing_for(&info, server);
            (!missing.is_empty()).then_some(LockedCheck { check: info, missing })
        })
        .collect()
}

/// Run the built-in pipeline (see [`pipeline`]): prepare the snapshot, run every applicable check, refine, rank and
/// summarize.
pub fn analyze(snapshot: Snapshot) -> Report {
    Pipeline::builtin().run(snapshot)
}

/// [`analyze`] with extra checks plugged in by an embedding application. Plugged-in findings are refined, ranked and
/// summarized exactly like built-in ones; a plugged-in check whose id is already taken is ignored.
pub fn analyze_with(snapshot: Snapshot, extra: &[Arc<dyn Check>]) -> Report {
    pipeline_with(extra).run(snapshot)
}

pub fn analyze_admitted(
    snapshot: Snapshot,
    extra: &[Arc<dyn Check>],
    roster: &culprit_core::Roster,
    engine: culprit_core::ResolvedEngine,
) -> culprit_core::Result<Report> {
    Pipeline::analyze_admitted(snapshot, extra, roster, engine)
}

// Only compatibility entries that have no caller-owned roster use this adapter.
fn compatibility_access(id: culprit_core::Engine) -> culprit_core::EngineAccess {
    let owner = culprit_core::builtin_roster().require(&id).expect("a built-in roster admits its declared engines");
    culprit_core::EngineAccess::admitted(owner)
}

#[cfg(test)]
fn test_engine_access(snapshot: &Snapshot) -> culprit_core::EngineAccess {
    let engine = culprit_core::builtin_roster().resolve(&snapshot.server.engine).unwrap();
    culprit_core::EngineAccess::admitted(engine)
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
    let owner = snapshot.server.engine;
    let roster = culprit_core::Roster::new([owner]).unwrap();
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
    use culprit_core::{CheckEngines, Engine, EngineAccess, EngineRefusal, ResolvedReport, ResolvedSnapshot, Roster};

    #[test]
    fn pipeline_and_views_execute_across_all_engines() {
        let fixtures = [
            (Engine::Mssql, include_str!("../../../fixtures/mssql-demo.json")),
            (Engine::Postgres, include_str!("../../../fixtures/postgres-demo.json")),
            (Engine::Yugabyte, include_str!("../../../fixtures/yugabyte-demo.json")),
            (Engine::Mysql, include_str!("../../../fixtures/mysql-demo.json")),
            (Engine::Sqlite, include_str!("../../../fixtures/sqlite-demo.json")),
            (Engine::Clickhouse, include_str!("../../../fixtures/clickhouse-demo.json")),
        ];
        let builtins = culprit_core::builtin_roster();
        assert_eq!(
            fixtures.map(|(engine, _)| engine).as_slice(),
            builtins.engines().map(culprit_core::ResolvedEngine::id).collect::<Vec<_>>(),
        );
        for (engine, fixture) in fixtures {
            let snapshot: Snapshot = serde_json::from_str(fixture).expect("fixture is a snapshot");
            let roster = Roster::new([engine]).unwrap();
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
        for id in [Engine::Mssql, Engine::Yugabyte, Engine::Mysql, Engine::Sqlite, Engine::Clickhouse] {
            let mut relabelled = snapshot.clone();
            let roster = Roster::new([id]).unwrap();
            let owner = roster.require(&id).unwrap();
            relabelled.server.engine = id;
            relabelled.server.product = owner.label().into();
            assert_eq!(
                ResolvedSnapshot::resolve(&relabelled, &roster).err(),
                Some(EngineRefusal::InvalidSource),
                "{id:?}"
            );
        }
    }
}
