//! Culprit's checks, and the pipeline that turns a snapshot into a report.
//!
//! - [`pipeline`]: the stages in order (prepare, detect, refine, rank) and how to extend them. Start here.
//! - [`all`]: each built-in binds an owner declaration to a diagnosis and its evidence requirements.
//! - `refine`: rules over every check's findings (one cause, one finding; statements that are history).
//! - The other modules are the checks, grouped by what they look at, and the views built from a report (dashboard,
//!   digest, index advice, drift, agent brief).

pub(crate) mod cases;
pub(crate) mod checks;
pub mod evidence;
pub mod history;
pub(crate) mod partition_tail;
pub mod pipeline;
mod portable;
#[cfg(test)]
#[path = "test_fixtures/postgres_settings_fixture.rs"]
mod postgres_settings_fixture;
#[cfg(test)]
mod provenance_tests;
mod refine;
mod registry;
#[cfg(test)]
#[path = "test_fixtures/retention_fixture.rs"]
mod retention_fixture;
#[cfg(test)]
#[path = "test_fixtures/statement_grant_fixture.rs"]
mod statement_grant_fixture;
mod summary;
pub(crate) mod support;
pub(crate) mod views;

// Expose check areas and concrete report views from a single module.
pub mod tuning {
    pub(crate) use super::checks::mssql::scope::plan_workload;
    pub use super::views::tuning::explain;
}
pub(crate) use checks::{indexes, pressure, queries};
#[cfg(test)]
pub(crate) use views::waits;
pub(crate) use views::{advisor, brief};
pub use views::{
    backup_history, cache_entry_memory, cleanup, columnstore_rowgroups, compilation, completed_spills,
    connection_outcomes, current_request_work, focused_blocking, history_diff, instance_resources, jobs, labelled,
    maintenance, maintenance_blocking, maintenance_progress, native_failures, page_server_reads, page_waits,
    performance_counters, query_runtime_fragments, query_wait_fragments, replication, request_memory,
    runtime_distributions, session_census, source_overhead, statement_grants, statement_work, storage, table_catalog,
    wait_counters,
};

use std::sync::Arc;

use crate::{Check, Report, SnapshotDraft as Snapshot};
use culprit_model::ServerInfo;
use culprit_model::finding::{CheckInfo, LockedCheck};

pub use advisor::index_advice_in;
pub use brief::{
    agent_brief_in, finding_step_in, finding_step_share_in, gone_after_rescan, metric_text, metric_text_in, query_share,
};
pub use dashboard::dashboard_in;
pub use digest::{DigestView, digest_in, digest_since_in};
pub use drift::{drift_in, drift_with_policies};
pub use pipeline::{Pipeline, Prepare, PrepareContext, Refine, shared_sections};
pub use plan_advice::annotate_admitted_plans as annotate_plans_in;
pub use plan_advice::{
    annotate_admitted_plans_with_policies, present_retained_plan_in, query_plan_insights_in,
    query_plan_insights_with_policies,
};
pub use portable::analyze_portable_snapshot;
pub(crate) use portable::scan_origin;
pub(crate) use refine::query_is_history;
pub use registry::RegisteredCheck;
pub use summary::summarize_in;
use views::digest;
pub use views::sql_lint::{CoreSqlLintOutcome, apply_sql_fixes_in, lint_sql_in, lint_sql_outcome_in};
pub use views::{dashboard, drift};

/// Every built-in check, in pipeline order.
pub fn all() -> Vec<RegisteredCheck> {
    checks::builtins().map(RegisteredCheck::builtin).collect()
}

/// True when `id` is the check identifier of a registered built-in diagnosis.
pub fn is_builtin_check_id(id: &str) -> bool {
    use std::collections::BTreeSet;
    use std::sync::LazyLock;
    static BUILTIN_CHECK_IDS: LazyLock<BTreeSet<&'static str>> =
        LazyLock::new(|| checks::builtins().map(|check| check.declaration().id.as_str()).collect());
    BUILTIN_CHECK_IDS.contains(id)
}

/// The checks whose findings say that a query runs slower than before, or than its other runs.
pub fn regression_checks() -> Vec<culprit_model::CheckId> {
    let declared = checks::builtins().map(|check| check.declaration());
    declared
        .filter(|check| check.refine_role.is_some_and(culprit_model::finding::FindingRole::compares_runs))
        .map(|check| check.id.clone())
        .collect()
}

pub fn pipeline_in(extra: &[Arc<dyn Check>], roster: &culprit_model::Roster) -> Pipeline {
    let engines = culprit_model::CheckEngines::Admitted(roster);
    extra.iter().fold(Pipeline::builtin(), |pipeline, check| pipeline.with_check_in(check.clone(), engines))
}

pub fn infos_in(extra: &[Arc<dyn Check>], roster: &culprit_model::Roster) -> Vec<CheckInfo> {
    let engines = culprit_model::CheckEngines::Admitted(roster);
    pipeline_in(extra, roster).checks().iter().map(|check| check.info_in(engines)).collect()
}

pub fn locked_in(server: &ServerInfo, extra: &[Arc<dyn Check>], roster: &culprit_model::Roster) -> Vec<LockedCheck> {
    infos_in(extra, roster)
        .into_iter()
        .filter(|info| info.engines.contains(&server.engine))
        .filter_map(|info| {
            let missing = culprit_checks::pipeline::missing_capabilities(&info, server);
            (!missing.is_empty()).then_some(LockedCheck { check: info, missing })
        })
        .collect()
}

pub fn analyze_admitted(
    snapshot: Snapshot,
    extra: &[Arc<dyn Check>],
    roster: &culprit_model::Roster,
    engine: culprit_model::Engine,
) -> culprit_model::error::Result<Report> {
    Pipeline::analyze_admitted(snapshot, extra, roster, engine)
}

#[cfg(test)]
fn test_engine_access(snapshot: &Snapshot) -> culprit_model::engine_access::EngineAccess {
    test_access(&snapshot.server.engine)
}

#[cfg(test)]
fn test_access(id: &culprit_model::EngineId) -> culprit_model::engine_access::EngineAccess {
    let owner = culprit_portable_roster::builtin_roster().resolve(id).unwrap();
    culprit_model::engine_access::EngineAccess::admitted(owner)
}

pub use views::group_replication;

pub use views::galera;

pub use views::index_configuration;

pub use views::indexed_views;

pub use views::commit_pipeline;
pub use views::output_grant_retention;
pub use views::provider_acquisition;
pub use views::transaction_metadata;

pub use views::readable_secondary_recovery;

#[cfg(test)]
mod tests {
    use super::{Snapshot, agent_brief_in, analyze_admitted, dashboard_in, digest_in, index_advice_in, lint_sql_in};
    use crate::{ResolvedReport, ResolvedSnapshot};
    use culprit_model::engine_access::EngineAccess;
    use culprit_model::{CheckEngines, EngineRefusal};

    fn engine_fixtures() -> [(culprit_model::EngineId, &'static str); 6] {
        [
            (culprit_portable_roster::engine_ids::MSSQL, include_str!("../../../../fixtures/mssql-demo.json")),
            (culprit_portable_roster::engine_ids::POSTGRES, include_str!("../../../../fixtures/postgres-demo.json")),
            (culprit_portable_roster::engine_ids::YUGABYTE, include_str!("../../../../fixtures/yugabyte-demo.json")),
            (culprit_portable_roster::engine_ids::MYSQL, include_str!("../../../../fixtures/mysql-demo.json")),
            (culprit_portable_roster::engine_ids::SQLITE, include_str!("../../../../fixtures/sqlite-demo.json")),
            (
                culprit_portable_roster::engine_ids::CLICKHOUSE,
                include_str!("../../../../fixtures/clickhouse-demo.json"),
            ),
        ]
    }

    #[test]
    fn a_scan_keeps_its_findings_and_says_so_if_nobody_can_say_who_is_responsible() {
        let (engine, fixture) = engine_fixtures().into_iter().next().unwrap();
        let named: Snapshot = serde_json::from_str(fixture).unwrap();
        let mut nameless = named.clone();
        // Its rows can't be named.
        nameless.id.clear();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let owner = roster.require(&engine).unwrap();
        let [named, nameless] =
            [named, nameless].map(|snapshot| analyze_admitted(snapshot, &[], &roster, owner).unwrap().findings);
        assert_eq!(nameless.len(), named.len());
        let mut without_an_answer = 0;
        for finding in &nameless {
            let named = named.iter().find(|named| named.id == finding.id).unwrap();
            let Some(case) = &finding.facts.case else {
                without_an_answer += 1;
                let said = finding.caveats.last().unwrap();
                assert!(said.starts_with("Culprit couldn't work out who is responsible for this: "), "{said}");
                continue;
            };
            // It names no row, so it needs no name for one.
            assert!(case.participants.is_empty(), "{}", finding.id);
            assert_eq!((Some(case), &finding.caveats), (named.facts.case.as_ref(), &named.caveats), "{}", finding.id);
        }
        assert!((1..nameless.len()).contains(&without_an_answer), "{without_an_answer} of {}", nameless.len());
    }

    #[test]
    fn pipeline_and_views_execute_across_all_engines() {
        let fixtures = engine_fixtures();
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
            for finding in &report.findings {
                let case = finding.facts.case.as_ref();
                assert!(case.is_some_and(|case| case.is_valid()), "{engine} {}: {:?}", finding.id, finding.caveats);
            }
            let admitted = ResolvedReport::resolve(&report, &roster).unwrap();
            let _ = dashboard_in(&admitted);
            let _ = index_advice_in(&admitted);
            let _ = admitted.snapshot().waits();
            let _ = digest_in(&admitted, None, 5, 5).unwrap();
            if let Some(finding) = report.findings.first() {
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
    fn preparing_a_scan_reuses_the_original_native_history_and_preserves_every_wire_field() {
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, fixture) in engine_fixtures() {
            let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let original = culprit_model::Digest::json(&snapshot).unwrap();
            let history = snapshot.observations.as_ptr();
            let context = super::PrepareContext {
                engine: EngineAccess::admitted(roster.require(&engine).unwrap()),
                roster: &roster,
                policies: crate::engines::builtin_analysis_policies(),
            };
            let (after, ()) = super::portable::with_prepared_scan(snapshot, context, |inputs| {
                let draft = inputs.source.wire();
                if !draft.observations.is_empty() {
                    assert!(std::ptr::eq(history, draft.observations.as_ptr()), "{engine:?}");
                }
                assert_eq!(draft.server.engine, inputs.base().fields().server.engine);
                assert_eq!(draft.id, inputs.base().fields().id);
                culprit_check_kit::statement_handle::verify_plan_rows(inputs.base(), draft.queries())?;
                Ok(())
            })
            .unwrap();
            assert_eq!(original, culprit_model::Digest::json(&after).unwrap(), "{engine:?}");
        }
    }

    #[test]
    fn invalid_native_companions_are_refused_before_any_prepared_scan_callback() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.observations.push(snapshot.observations[0].clone());
        let roster = culprit_portable_roster::builtin_roster();
        let context = super::PrepareContext {
            engine: EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap()),
            roster: &roster,
            policies: crate::engines::builtin_analysis_policies(),
        };
        assert!(snapshot.checked_base().is_err());
        assert!(
            super::portable::with_prepared_scan::<()>(snapshot, context, |_| {
                panic!("duplicate index evidence cannot reach a diagnosis")
            })
            .is_err()
        );
    }

    #[test]
    fn shared_replay_matches_independent_check_results_in_registration_order_on_every_engine() {
        for (engine, fixture) in engine_fixtures() {
            let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let source = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
            let engines = CheckEngines::Admitted(&roster);
            let mut independent = Vec::new();
            for check in super::all() {
                let info = check.info_in(engines);
                if info.engines.contains(&engine) {
                    let returned = check.run_in(&snapshot, source.access(), source.plans()).unwrap();
                    independent.extend(returned.into_iter().map(|finding| finding.base.map_facts(|facts| facts.base)));
                }
            }
            let replay = super::analyze_portable_snapshot(source, Default::default(), &[]).unwrap().listed;
            assert!(!replay.is_empty(), "{engine:?} supplies a positive case");
            assert_eq!(independent.len(), replay.len(), "{engine:?}");
            for (expected, actual) in independent.iter().zip(&replay) {
                assert_eq!(expected, actual, "{engine:?} {:?}", expected.check);
            }
        }
    }

    #[test]
    fn a_relabelled_postgres_snapshot_is_not_valid_under_any_other_owner() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        for id in [
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::YUGABYTE,
            culprit_portable_roster::engine_ids::MYSQL,
            culprit_portable_roster::engine_ids::SQLITE,
            culprit_portable_roster::engine_ids::CLICKHOUSE,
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
use culprit_model::plan::fixture as plan_fixture;

#[path = "mssql/plan_capture/mod.rs"]
pub mod mssql_plan_capture;
pub(crate) mod plan_advice;
pub mod plan_catalog;
pub mod plan_presentation;
pub mod plan_runs;
