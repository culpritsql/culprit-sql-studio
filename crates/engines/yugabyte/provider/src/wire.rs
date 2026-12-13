//! Wire policy for the selected provider.

use culprit_model::{Error, ResolvedEngine, Result, plan::PlanKind, t};
use culprit_pgwire_host::{PlanPolicy, WirePolicy, executor::VirtualIndexes};
use culprit_protocol::connection::ConnectionSpec;
use culprit_yugabyte_portable::ID;

use culprit_yugabyte_knowledge::{
    family::session::{self, planner},
    probe,
};
pub(crate) static POLICY: WirePolicy = WirePolicy {
    owner: ID,
    statement_suffix: Some(culprit_yugabyte_knowledge::hints::PLAN_HISTORY_SKIP_COMMENT),
    entra_host_refusal,
    plan: PlanPolicy {
        elevated: |reader| Box::pin(session::elevated(reader)),
        foreign_code: |reader| Box::pin(session::foreign_code(reader)),
        server_version: |reader| Box::pin(planner::server_version(reader)),
        estimated: planner::estimated,
        actual: probe::actual_plan,
        native_generic: planner::generic,
        prepared: culprit_pgwire_host::PreparedPlan {
            name: planner::PREPARED_NAME,
            pending: |reader| Box::pin(planner::pending(reader)),
            parameters: |reader| Box::pin(planner::parameters(reader)),
            explain: planner::prepared,
        },
        generic: probe::generic_plan,
        withheld: crate::trust::withheld,
    },
};

pub(crate) fn connector(spec: &ConnectionSpec, owner: ResolvedEngine) -> Result<culprit_pgwire_host::Connector> {
    culprit_pgwire_host::Connector::new_in(spec, owner, &POLICY)
}

fn entra_host_refusal() -> Error {
    Error::new(culprit_model::ErrorCode::PermissionDenied, t!("provider.yugabyte.error.auth"))
}

pub(crate) fn decode_plan(
    json: &str,
    kind: PlanKind,
    statement: &str,
    owner: ResolvedEngine,
) -> Result<crate::YugabytePlan> {
    if owner.id() != ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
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
        if !culprit_model::sql::creates_index_for_grammar(statement, grammar) {
            return Err(Error::invalid(t!("provider.pgwire.error.not_create_index")));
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
    let Some(facts) = plan.native() else {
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
            let digest = culprit_model::plan::digest(sql.as_bytes());
            assert!(captured.contains(&format!("/* culprit:monitor */ /* culprit:template:{digest} */")));
        }
        assert!(captured.ends_with("/* __YB_STAT_PLANS_SKIP */ /* culprit */"));
        assert_eq!(captured.matches("__YB_STAT_PLANS_SKIP").count(), 1);
        assert!(captured.starts_with(sql.strip_suffix(culprit_pgwire::rows::TAG).unwrap_or(sql).trim_end()));
    }
}

#[cfg(test)]
#[test]
fn identifiers_use_the_admitted_dialect() {
    use culprit_yugabyte_knowledge::family::quote_ident_for;
    let ysql = &culprit_yugabyte_portable::PROFILE;
    assert_eq!(quote_ident_for(ysql, ""), Err(culprit_model::dialect::EmptyIdentifier));
    assert_eq!(quote_ident_for(ysql, "nonconcurrently").unwrap(), r#""nonconcurrently""#);
}

#[cfg(test)]
#[test]
fn own_statement_sql_quotes_schema_and_binds_queryid() {
    use culprit_yugabyte_knowledge::statements::{own_statement_sql, statement_relation};
    let relation = statement_relation(false, Some(r#"stats"schema"#), &culprit_yugabyte_portable::PROFILE).unwrap();
    let sql = own_statement_sql(&relation);
    assert!(sql.contains(r#"FROM "stats""schema"."pg_stat_statements" "#));
    assert!(sql.contains("WHERE queryid=($1::bigint[])[1] "));
}
