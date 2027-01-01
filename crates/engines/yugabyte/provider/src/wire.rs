//! Wire policy for the selected provider.

use culprit_model::{Engine, Error, Result, plan::PlanKind, t};
use culprit_pgwire_host::{LostReadPolicy, PlanPolicy, WirePolicy, executor::VirtualIndexes};
use culprit_protocol::connection::ConnectionSpec;
use culprit_yugabyte_portable::ID;

use culprit_yugabyte_knowledge::{
    family::{
        hypopg, lost_read,
        session::{self, planner},
    },
    own_node::OwnNode,
    probe,
};
pub(crate) static POLICY: WirePolicy = WirePolicy {
    owner: ID,
    statement_suffix: Some(culprit_yugabyte_knowledge::hints::PLAN_HISTORY_SKIP_COMMENT),
    own_setting: Some(probe::LEAVE_MEMORY_UNMEASURED),
    // When the catalog has changed while a statement ran, and the statement then fails, the server runs it again. It does
    // that after a time limit and after a request to stop, too, and the second run gets a whole new limit. It looks only
    // at the first statement of a message, and doesn't repeat one that isn't SELECT, INSERT, UPDATE or DELETE.
    before_each_read: Some(culprit_pgwire_host::connect::READ_ONLY),
    // What the server would have repeated: a table that is gone since the read began, and a read that has to start again.
    once_more_after: &["XX000", "40001"],
    // A change of one row isn't a transaction of its own: the storage writes it at once. YSQL looks for a request to stop only
    // when the storage has answered, and then says "cancelled" about a row that is written.
    // https://github.com/yugabyte/yugabyte-db/blob/v2026.1.2.0/src/yb/yql/pggate/pg_client.cc (DoSyncRPCImpl)
    rolled_back_if_cancelled: |_| false,
    entra_host_refusal,
    database_access: culprit_yugabyte_knowledge::family::rights::DATABASE_ACCESS,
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
    lost_read: LostReadPolicy {
        identify: |version| {
            [lost_read::identify(Some(&OwnNode::of_login(version).same_server())), lost_read::identify(None)]
        },
        session: lost_read::session,
        ask: |reader, sessions| {
            Box::pin(async move {
                let node = OwnNode::of_login(reader.server_version().await?.as_deref());
                lost_read::ask(reader, sessions, &node.same_server()).await
            })
        },
    },
};

pub(crate) fn connector(spec: &ConnectionSpec, owner: Engine) -> Result<culprit_pgwire_host::Connector> {
    culprit_pgwire_host::Connector::new_in(spec, owner, &POLICY)
}

fn entra_host_refusal() -> Error {
    Error::new(culprit_model::ErrorCode::PermissionDenied, t!("provider.yugabyte.error.auth"))
}

pub(crate) fn decode_plan(json: &str, kind: PlanKind, statement: &str, owner: Engine) -> Result<crate::YugabytePlan> {
    if owner.id() != ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    crate::native_plan::parse(json, kind, Some(statement))
}

pub(crate) static VIRTUAL_INDEXES: VirtualIndexes = VirtualIndexes {
    namespace: |reader| Box::pin(hypopg::namespace(reader)),
    statements: hypopg::statements,
    candidate: hypopg::candidate,
    created_names: hypopg::created_names,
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
        let captured = capture_sql(None, POLICY.statement_suffix, operation, sql).await;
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
#[tokio::test]
async fn a_statement_that_this_server_never_repeats_goes_in_front_of_each_read() {
    use culprit_pgwire::wire_fixture::{Send, capture_sql};
    use culprit_pgwire_host::{connect::session_setup, read::telemetry_setup};
    let before = POLICY.before_each_read.unwrap();
    let sent = capture_sql(Some(before), POLICY.statement_suffix, Send::OwnedRead, "SELECT 1").await;
    let mark = "/* __YB_STAT_PLANS_SKIP */ /* culprit */";
    assert!(sent.starts_with(&format!("SET default_transaction_read_only = on\n{mark}; SELECT 1\n")), "{sent}");
    assert_eq!(sent.matches(mark).count(), 2, "the server counts them apart: {sent}");
    // An approval signs the setup, so nothing unsigned is sent, and the statement changes nothing.
    for setup in [telemetry_setup(&Default::default()), session_setup(culprit_pgwire_host::INTERACTIVE)] {
        assert!(setup.starts_with(before), "{setup}");
    }
}

#[cfg(test)]
#[test]
fn a_session_switches_off_the_measurement_of_everybodys_memory_without_an_operator_or_a_row() {
    let own = POLICY.own_setting.unwrap();
    assert!(own.contains("'yb_enable_memory_tracking'") && own.contains("set_config(s.name,'off',false) IS NULL"));
    // The setup asks for no rows, and an interactive session keeps the search path of its database.
    assert!(!own.contains('=') && !own.contains(';'), "{own}");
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
