//! PostgreSQL session ownership, plan capabilities and native plan decoding.
use culprit_pgwire_host::{LostReadPolicy, PlanPolicy, WirePolicy};

#[cfg(test)]
mod dispatch;

#[cfg(test)]
mod tests {
    use culprit_model::interactive::ExplainMode;
    use culprit_pgwire::rows::tagged;
    use culprit_pgwire_host::{INTERACTIVE, map_error, query_one};
    use culprit_protocol::connection::ConnectionSpec;

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database and CULPRIT_PREVIEW_PG_PORT / DATABASE / PASSWORD"]
    async fn live_table_preview_enforces_a_server_execution_budget() {
        let mut spec = ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(std::env::var("CULPRIT_PREVIEW_PG_PORT").unwrap().parse().unwrap()),
            database: Some(std::env::var("CULPRIT_PREVIEW_PG_DATABASE").unwrap()),
            user: Some("postgres".into()),
            password: std::env::var("CULPRIT_PREVIEW_PG_PASSWORD").ok().map(Into::into),
            ..Default::default()
        };
        spec.options.insert("sslmode".into(), "disable".into());
        let provider = crate::PostgresProvider::new(&spec).unwrap();
        let started = std::time::Instant::now();
        let error = provider.preview("SELECT pg_sleep(30)", 100).await.unwrap_err();
        assert_eq!(error.code, culprit_model::ErrorCode::Timeout);
        assert!(started.elapsed() < culprit_model::limits::OBSERVE_TIMEOUT);
        let result = provider.preview("SELECT 42 AS answer", 100).await.unwrap();
        assert_eq!(result.rows[0][0], serde_json::json!(42));
    }

    #[tokio::test]
    #[ignore = "requires a disposable PostgreSQL database with HypoPG available and CULPRIT_HYPOPG_PG_TEST_PORT"]
    async fn live_postgres_hypothetical_registration_uses_read_only_trust_and_leaves_no_real_index() {
        let port =
            std::env::var("CULPRIT_HYPOPG_PG_TEST_PORT").expect("set CULPRIT_HYPOPG_PG_TEST_PORT").parse().unwrap();
        let mut spec = ConnectionSpec {
            host: "127.0.0.1".into(),
            port: Some(port),
            user: Some("postgres".into()),
            database: Some("culprit_hypopg".into()),
            password: std::env::var("CULPRIT_HYPOPG_PG_TEST_PASSWORD").ok().map(Into::into),
            environment: culprit_model::Environment::Local,
            ..Default::default()
        };
        spec.options.insert("sslmode".into(), "disable".into());
        let provider = crate::PostgresProvider::new(&spec).unwrap();
        let admin = provider.connector.connect_unsettled_for_test(INTERACTIVE).await.unwrap();
        admin.batch_execute(&tagged("SET default_transaction_read_only=off")).await.unwrap();
        admin.batch_execute(&tagged("CREATE EXTENSION IF NOT EXISTS hypopg")).await.unwrap();
        let pid = query_one(&admin, "SELECT pg_backend_pid()::text AS pid").await.unwrap().unwrap().string("pid");
        let schema = format!("culprit_hypothetical_{pid}");
        let role = format!("culprit_hypothetical_role_{pid}");
        admin.batch_execute(&tagged(&format!("CREATE SCHEMA {schema}; CREATE ROLE {role}; CREATE TABLE {schema}.items(id int PRIMARY KEY, value int); INSERT INTO {schema}.items SELECT n,n FROM generate_series(1,5000) n; ANALYZE {schema}.items"))).await.unwrap();
        let observed = async {
            let sql = format!("SELECT * FROM {schema}.items WHERE value=42");
            let index = format!("CREATE INDEX culprit_virtual ON {schema}.items(value)");
            let plan = provider.explain_hypothetical(&sql, std::slice::from_ref(&index)).await?;
            let parameterized = provider
                .explain_hypothetical(&format!("SELECT * FROM {schema}.items WHERE value=$1"), std::slice::from_ref(&index))
                .await?;
            admin.batch_execute(&tagged(&format!("GRANT USAGE,CREATE ON SCHEMA {schema} TO {role}; CREATE FUNCTION {schema}.other_role_code(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1'; ALTER FUNCTION {schema}.other_role_code(int) OWNER TO {role}"))).await.map_err(map_error)?;
            let refused = provider.explain_hypothetical(&sql, std::slice::from_ref(&index)).await;
            admin.batch_execute(&tagged(&format!("DROP FUNCTION {schema}.other_role_code(int)"))).await.map_err(map_error)?;
            let failed = provider
                .explain_hypothetical(&format!("SELECT missing_column FROM {schema}.items"), std::slice::from_ref(&index))
                .await;
            let plain = provider.explain(&sql, ExplainMode::Estimated).await?;
            let real = query_one(&admin, &format!("SELECT count(*)::text AS n FROM pg_index WHERE indrelid='{schema}.items'::regclass"))
                .await?
                .unwrap()
                .string("n");
            Ok::<_, culprit_model::Error>((plan, parameterized, refused, failed, plain, real))
        }
        .await;
        admin.batch_execute(&tagged(&format!("DROP SCHEMA {schema} CASCADE; DROP ROLE {role}"))).await.unwrap();
        let (plan, parameterized, refused, failed, plain, real) = observed.unwrap();
        assert_eq!(plan.engine, culprit_postgres_portable::ID);
        assert!(plan.props.contains_key("VirtualIndexes"));
        assert!(plan.nodes().iter().any(|n| n.index.as_deref().is_some_and(|name| name.contains("btree"))));
        assert!(plan.nodes().iter().any(|n| n.table_rows == Some(5000.0)));
        assert_eq!(parameterized.kind, culprit_model::plan::PlanKind::Generic);
        assert!(parameterized.props.contains_key("VirtualIndexes"));
        assert_eq!(refused.unwrap_err().code, culprit_model::ErrorCode::PermissionDenied);
        assert!(failed.is_err());
        assert!(!plain.props.contains_key("VirtualIndexes"));
        assert_eq!(real, "1", "only the original primary key may exist");
    }
}

use culprit_model::{Engine, Error, ErrorCode, Result, plan::PlanKind, t};
use culprit_pgwire_host::executor::VirtualIndexes;
use culprit_postgres_portable::ID;
use culprit_protocol::connection::ConnectionSpec;

use culprit_postgres_knowledge::{
    family::{
        hypopg, lost_read,
        session::{self, planner},
    },
    probe,
};
pub(crate) static POLICY: WirePolicy = WirePolicy {
    owner: ID,
    statement_suffix: None,
    own_setting: None,
    before_each_read: None,
    once_more_after: &[],
    rolled_back_if_cancelled: culprit_postgres_knowledge::interactive::is_rolled_back_if_cancelled,
    entra_host_refusal,
    database_access: culprit_postgres_knowledge::family::rights::DATABASE_ACCESS,
    plan: PlanPolicy {
        elevated: |reader| Box::pin(session::elevated(reader)),
        foreign_code: |reader| Box::pin(crate::trust::foreign_code(reader)),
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
        identify: |_| [lost_read::identify(Some(probe::SAME_SERVER)), lost_read::identify(None)],
        session: lost_read::session,
        ask: |reader, sessions| Box::pin(lost_read::ask(reader, sessions, probe::SAME_SERVER)),
    },
};

pub fn connector(spec: &ConnectionSpec, owner: Engine) -> Result<culprit_pgwire_host::Connector> {
    culprit_pgwire_host::Connector::new_in(spec, owner, &POLICY)
}

fn entra_host_refusal() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("provider.pgwire.connect.entra_host"))
}

pub(crate) fn decode_plan(json: &str, kind: PlanKind, statement: &str, owner: Engine) -> Result<crate::PostgresPlan> {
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
fn the_registered_virtual_index_experiment_binds_candidates_in_the_selected_namespace() {
    let dialect = crate::fixture_owner().dialect();
    assert!((VIRTUAL_INDEXES.statements)(None, dialect).is_err());
    let (reset, create) = (VIRTUAL_INDEXES.statements)(Some("system_user"), dialect).unwrap();
    assert_eq!(reset, r#"SELECT "system_user".hypopg_reset()"#);
    assert_eq!(create, r#"SELECT * FROM "system_user".hypopg_create_index($1)"#);
    let candidate = (VIRTUAL_INDEXES.candidate)(
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders ON orders (id)",
        culprit_postgres_portable::PROFILE.grammar(),
    )
    .unwrap();
    assert_eq!(candidate, "CREATE INDEX idx_orders ON orders (id)");
    assert!((VIRTUAL_INDEXES.created_names)(&candidate, &[]).is_err());
}

#[cfg(test)]
#[test]
fn live_explain_uses_its_owner_registration() {
    let owner = crate::fixture_owner();
    let input = r#"[{"Plan":{"Node Type":"Seq Scan", "Relation Name":"orders", "Total Cost":1}}]"#;
    let plan = decode_plan(input, PlanKind::Estimated, "SELECT * FROM orders", owner).unwrap();
    assert_eq!(plan.engine, ID);
    assert_eq!(plan.statement.as_deref(), Some("SELECT * FROM orders"));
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
        assert!(captured.ends_with("/* culprit */"));
        assert_eq!(captured.matches("__YB_STAT_PLANS_SKIP").count(), 0);
        assert!(captured.starts_with(sql.strip_suffix(culprit_pgwire::rows::TAG).unwrap_or(sql).trim_end()));
    }
}

#[cfg(test)]
#[test]
fn identifiers_use_the_admitted_dialect() {
    use culprit_postgres_knowledge::family::quote_ident_for;
    let postgres = &culprit_postgres_portable::PROFILE;
    assert_eq!(quote_ident_for(postgres, ""), Err(culprit_model::dialect::EmptyIdentifier));
    assert_eq!(quote_ident_for(postgres, "order").unwrap(), r#""order""#);
    assert_eq!(quote_ident_for(postgres, "nonconcurrently").unwrap(), "nonconcurrently");
    assert_eq!(quote_ident_for(postgres, "app_user").unwrap(), "app_user");
    assert_eq!(quote_ident_for(postgres, "AppUser").unwrap(), "\"AppUser\"");
    assert_eq!(quote_ident_for(postgres, "we\"ird").unwrap(), "\"we\"\"ird\"");
}
