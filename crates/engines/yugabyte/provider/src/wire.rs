//! Wire policy for the selected provider.

use culprit_core::{Error, ErrorCode, Plan, PlanKind, ResolvedConnection, ResolvedEngine, Result, t};
use culprit_pgwire_host::{GenericPlan, PlanPolicy, WirePolicy, executor::VirtualIndexes};
use culprit_yugabyte_portable::ID;

pub(crate) static POLICY: WirePolicy = WirePolicy {
    owner: ID,
    statement_suffix: Some(culprit_yugabyte_knowledge::hints::PLAN_HISTORY_SKIP_COMMENT),
    entra_host_refusal,
    plan: PlanPolicy {
        analyze_option: "DIST",
        generic: generic_plan,
        decode: decode_plan,
        withheld: crate::trust::withheld,
    },
};

pub(crate) fn connector(connection: ResolvedConnection<'_>) -> Result<culprit_pgwire_host::Connector> {
    culprit_pgwire_host::Connector::new_in(connection, &POLICY)
}

const MIN_GENERIC_VERSION: u32 = 120_000;

fn generic_plan(version: u32) -> Result<GenericPlan> {
    if version < MIN_GENERIC_VERSION {
        return Err(Error::new(ErrorCode::Unsupported, t!("collection.unsupported"))
            .with_hint(t!("provider.postgres.error.generic_old_version_hint")));
    }
    Ok(if version >= 160_000 { GenericPlan::Native } else { GenericPlan::PreparedFallback })
}

fn entra_host_refusal() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("provider.yugabyte.error.auth"))
}

pub(crate) fn decode_plan(json: &str, kind: PlanKind, statement: &str, owner: ResolvedEngine) -> Result<Plan> {
    if owner.id() != ID {
        return Err(culprit_core::EngineRefusal::InvalidSource.into());
    }
    crate::native_plan::parse(json, kind, Some(statement))
}

pub(crate) static VIRTUAL_INDEXES: VirtualIndexes = VirtualIndexes {
    namespace_sql: culprit_yugabyte_knowledge::family::hypopg::NAMESPACE_SQL,
    statements: |namespace| {
        let experiment = culprit_yugabyte_knowledge::family::hypopg::Experiment::from_namespace(
            namespace,
            culprit_yugabyte_portable::PROFILE.dialect(),
        )?;
        Ok((experiment.reset_sql, experiment.create_sql))
    },
    candidate: |statement, grammar| {
        if !culprit_core::sql::creates_index_for_grammar(statement, grammar) {
            return Err(Error::invalid(t!("provider.postgres.error.not_create_index")));
        }
        Ok(culprit_yugabyte_knowledge::family::hypopg::candidate_argument(statement))
    },
    created: culprit_yugabyte_knowledge::family::hypopg::require_created,
};

#[cfg(test)]
#[test]
fn live_explain_uses_its_owner_registration() {
    let owner = crate::fixture_owner();
    let input = r#"[{"Plan":{"Node Type":"Seq Scan", "Relation Name":"orders", "Total Cost":1, "Storage Table Read Requests": 0}}]"#;
    let plan = decode_plan(input, PlanKind::Estimated, "SELECT * FROM orders", owner).unwrap();
    assert_eq!(plan.engine, ID);
    assert_eq!(plan.statement.as_deref(), Some("SELECT * FROM orders"));
    let Some(culprit_portable_roster::AnyNativePlan::Yugabyte(facts)) = plan.native() else {
        panic!("live plan lost its storage measurements");
    };
    assert_eq!(facts.nodes[&plan.root.id].read_requests, Some(0.0));
}

#[cfg(test)]
#[tokio::test]
async fn wire_applies_owner_decoration_once_to_setup_reads_preparation_and_cleanup() {
    use culprit_pgwire::wire_fixture::{Send, capture_sql};
    use culprit_pgwire_host::connect::session_setup;
    let setup = session_setup(culprit_pgwire_host::INTERACTIVE);
    for (operation, sql) in [
        (Send::Batch, setup.as_str()),
        (Send::Monitoring, "SELECT 1"),
        (Send::Prepare, "SELECT $1::integer"),
        (Send::Batch, "ROLLBACK"),
    ] {
        let captured = capture_sql(POLICY.statement_suffix, operation, sql).await;
        if matches!(operation, Send::Monitoring) {
            let digest = culprit_core::telemetry::digest(sql.as_bytes());
            assert!(captured.contains(&format!("/* culprit:monitor */ /* culprit:template:{digest} */")));
        }
        assert!(captured.ends_with("/* __YB_STAT_PLANS_SKIP */ /* culprit */"));
        assert_eq!(captured.matches("__YB_STAT_PLANS_SKIP").count(), 1);
        assert!(captured.starts_with(sql.strip_suffix(culprit_pgwire::rows::TAG).unwrap_or(sql).trim_end()));
    }
}
