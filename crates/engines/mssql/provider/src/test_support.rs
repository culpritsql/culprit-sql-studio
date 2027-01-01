//! Disposable loopback SQL Server fixture helpers; production endpoints are never accepted.
use crate::conn::MsClient;
use std::time::Duration;
use tiberius::{AuthMethod, Config, EncryptionLevel};
#[cfg(any(test, feature = "native-test-support"))]
mod actual_plans;
pub(crate) mod cost_receipts;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod full_scan;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod idle_census;
#[cfg(test)]
pub(crate) mod idle_sessions;
pub(crate) mod owned_case;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod owned_control;
pub(crate) mod owned_source;
#[cfg(feature = "native-test-support")]
pub use owned_source::agent::AgentJob;
#[cfg(feature = "native-test-support")]
pub use owned_source::limited_login::{HeldRights, LimitedLogin, LoginChange, ON_ITS_DATABASE};
#[cfg(feature = "native-test-support")]
pub use owned_source::replica_workload::{ReplicaWorkload, with_replica_workload};
#[cfg(feature = "native-test-support")]
pub use owned_source::state_witness::FileOracle;
#[cfg(feature = "native-test-support")]
pub use owned_source::suspect_pages::{
    SUSPECT_HISTORY_CONTROL_QUERIES, SuspectHistoryControl, SuspectHistorySettlement,
};
#[cfg(feature = "native-test-support")]
pub use owned_source::table_memory::TableMemoryControl;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod parameter_variants;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod query_store_probes;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod recorded_runtime;
#[cfg(any(test, feature = "native-test-support"))]
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub mod suspect_pages_scan;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use actual_plans::actual_plan_capture;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) use actual_plans::actual_plan_capture_admitted;
#[cfg(test)]
pub(crate) use actual_plans::actual_plans;
#[cfg(feature = "native-test-support")]
pub(crate) use actual_plans::metadata_plans;
pub use cost_receipts::receipt_directory;
pub use cost_receipts::save_cost_receipt;
#[cfg(any(test, feature = "native-test-support"))]
pub use owned_source::OwnedSourceFixture;
pub(crate) use owned_source::verify_owned_source;

pub(crate) fn config(port: u16, database: &str, password: &str, application: &str) -> Config {
    let mut config = Config::new();
    config.host("127.0.0.1");
    config.port(port);
    config.database(database);
    config.application_name(application);
    config.authentication(AuthMethod::sql_server("sa", password));
    config.encryption(EncryptionLevel::Off);
    config.trust_cert();
    config.command_timeout(Some(Duration::from_secs(40)));
    config
}
#[cfg(test)]
pub(crate) async fn measured_read(
    pool: std::sync::Arc<crate::conn::Pool>,
    port: u16,
    password: &str,
    database: &str,
    budget: culprit_protocol::CollectionBudget,
) -> culprit_model::Result<crate::read::measurement::MeasuredRead> {
    let observer = config(port, database, password, "culprit-cost-observer");
    measured_read_with_observer(pool, port, observer, budget).await
}

pub(crate) async fn measured_read_with_observer(
    pool: std::sync::Arc<crate::conn::Pool>,
    port: u16,
    observer: Config,
    budget: culprit_protocol::CollectionBudget,
) -> culprit_model::Result<crate::read::measurement::MeasuredRead> {
    budget.validate()?;
    pool.ensure_available()?;
    let observer_pool = std::sync::Arc::new(crate::conn::Pool::new(observer, None));
    let observer = crate::read::measurement::HeldObserver::acquire(observer_pool).await?;
    crate::read::measurement::MeasuredRead::open(pool, "127.0.0.1", port, observer, budget).await
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn batch(client: &mut MsClient, sql: &str) {
    client.simple_query(sql).await.unwrap().into_results().await.unwrap();
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn session_id(client: &mut MsClient) -> String {
    crate::conn::query_one(client, "SELECT /* culprit fixture */ CONVERT(varchar(16),@@SPID) AS id")
        .await
        .unwrap()
        .string("id")
}

/// Waits until SQL Server lists this many such requests (`r`) of its sessions (`s`).
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn until_requests(client: &mut MsClient, such: &str, expected: i64) -> culprit_model::Result<()> {
    let count = format!(
        "SELECT /* culprit fixture */ COUNT_BIG(*) AS requests FROM sys.dm_exec_requests AS r \
         JOIN sys.dm_exec_sessions AS s ON s.session_id=r.session_id WHERE {such}"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let rows = crate::conn::query(client, &count).await.map_err(crate::conn::map_error)?;
        let seen = rows.first().map(|row| crate::read::integer(row, "requests")).transpose()?;
        if seen == Some(expected) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let message = format!("{seen:?} and not {expected} requests with {such}");
            return Err(culprit_model::Error::new(culprit_model::ErrorCode::InvalidInput, message));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An independent fixture session. It never shares the production reader's uncertainty fence.
pub(crate) async fn connect(config: &Config, kind: crate::conn::SessionKind) -> culprit_model::Result<MsClient> {
    crate::conn::Pool::new(config.clone(), None).connect(kind).await
}

/// A session of a scene. The session of a person gives up after two seconds if it waits for a lock. Where a scene keeps the
/// server busy, its own sessions have to wait longer, and the limit of their statements ends a wait that never ends.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn connect_patiently(config: &Config) -> culprit_model::Result<MsClient> {
    let mut client = connect(config, crate::conn::SessionKind::User).await?;
    batch(&mut client, "SET LOCK_TIMEOUT -1").await;
    Ok(client)
}

/// Removes what a scene made, after its sessions hung up. SQL Server can still hold their locks then, so this waits for them,
/// and says who has one if the wait takes too long.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn clean_up(client: &mut MsClient, sql: &str) {
    // Less than the limit of a statement, so that the server answers.
    let removed =
        async { client.simple_query(format!("SET LOCK_TIMEOUT 30000; {sql}")).await?.into_results().await.map(drop) };
    if let Err(error) = removed.await {
        const HOLDERS: &str = "SELECT TOP(20) /* culprit fixture */ CONCAT(l.request_session_id,N' ',s.program_name,N' ',s.status,N' ',\
                               r.command,N' ',l.resource_type,N' ',l.request_mode,N' ',l.request_status) AS holder \
                               FROM sys.dm_tran_locks AS l LEFT JOIN sys.dm_exec_sessions AS s ON s.session_id=l.request_session_id \
                               LEFT JOIN sys.dm_exec_requests AS r ON r.session_id=l.request_session_id \
                               WHERE l.resource_database_id=DB_ID() AND l.resource_type<>N'DATABASE'";
        let holders = crate::conn::query(client, HOLDERS).await;
        let holders = holders.map(|rows| rows.iter().map(|row| row.string("holder")).collect::<Vec<_>>());
        panic!("the scene could not be removed: {error}. These hold or want locks: {holders:?}");
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) async fn query_store_ready(client: &mut crate::conn::MsClient) {
    const READINESS_TIMEOUT: Duration = Duration::from_secs(10);
    const READINESS_POLL: Duration = Duration::from_millis(50);
    const WARMUP: &str = "SELECT COUNT_BIG(*) AS ready FROM dbo.query_store_readiness_fixture";
    batch(client, "CREATE TABLE dbo.query_store_readiness_fixture(id int NOT NULL);INSERT dbo.query_store_readiness_fixture VALUES(1)").await;
    let deadline = tokio::time::Instant::now() + READINESS_TIMEOUT;
    loop {
        let options =
            crate::conn::query_one(client, "SELECT actual_state,readonly_reason FROM sys.database_query_store_options")
                .await
                .unwrap();
        if options.f64("actual_state") == Some(2.0) {
            batch(client, WARMUP).await;
            batch(client, "EXEC sys.sp_query_store_flush_db").await;
            let captured = crate::conn::query_one(client, &format!(
                "SELECT COUNT_BIG(*) AS captured FROM sys.query_store_query_text qt JOIN sys.query_store_query q ON q.query_text_id=qt.query_text_id JOIN sys.query_store_plan p ON p.query_id=q.query_id JOIN sys.query_store_runtime_stats rs ON rs.plan_id=p.plan_id WHERE qt.query_sql_text=N'{}' AND rs.count_executions>0", WARMUP.replace('\'', "''")
            )).await.unwrap();
            if captured.f64("captured").is_some_and(|count| count > 0.0) {
                return;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Query Store did not acknowledge fixture capture readiness: {options:?}"
        );
        tokio::time::sleep(READINESS_POLL).await;
    }
}

#[cfg(test)]
pub(crate) async fn assert_no_execution_grant(
    client: &mut MsClient,
    sql: &str,
    parameters: Vec<crate::read::Parameter>,
) -> Vec<String> {
    // This validator remains restricted to Culprit's metadata statements. Owned fixture workload plans use the
    // shared capture helper directly and establish their own runtime evidence instead of asserting no grant.
    let plans = actual_plans(client, sql, parameters).await;
    assert_plans_without_execution_grant(&plans);
    plans
}

/// Optional showplan applies only to source metadata replay. None means unknown, never a zero-grant proof.
#[cfg(feature = "native-test-support")]
pub(crate) async fn observe_metadata_execution_grant(
    client: &mut MsClient,
    sql: &str,
    parameters: Vec<crate::read::Parameter>,
) -> Option<Vec<String>> {
    let plans = actual_plans::metadata_plans(client, sql, parameters).await?;
    assert_plans_without_execution_grant(&plans);
    Some(plans)
}

#[cfg(any(test, feature = "native-test-support"))]
fn assert_plans_without_execution_grant(plans: &[String]) {
    for xml in plans {
        culprit_mssql_portable::plan::xml::read(xml, |document| {
            let document = document.unwrap();
            assert_eq!(document.root_element().tag_name().name(), "ShowPlanXML");
            for node in document.descendants().filter(|node| node.is_element()) {
                assert!(
                    !matches!(node.attribute("PhysicalOp"), Some("Hash Match" | "Sort")),
                    "grant-bearing operator in metadata diagnostic: {xml}"
                );
                if node.tag_name().name() == "MemoryGrantInfo" {
                    for name in [
                        "GrantedMemory",
                        "RequestedMemory",
                        "RequiredMemory",
                        "DesiredMemory",
                        "SerialRequiredMemory",
                        "SerialDesiredMemory",
                        "MaxUsedMemory",
                    ] {
                        assert!(
                            node.attribute(name).is_none_or(|value| value.parse::<u64>() == Ok(0)),
                            "{name} in diagnostic actual plan: {xml}"
                        );
                    }
                }
            }
        });
    }
}

#[test]
#[should_panic(expected = "GrantedMemory in diagnostic actual plan")]
fn metadata_plan_presence_cannot_hide_a_positive_execution_grant() {
    assert_plans_without_execution_grant(&[
        r#"<ShowPlanXML><QueryPlan><MemoryGrantInfo GrantedMemory="1" /></QueryPlan></ShowPlanXML>"#.into(),
    ]);
}

pub fn shutdown_state(shutdown: culprit_protocol::SourceShutdown) -> &'static str {
    match shutdown {
        culprit_protocol::SourceShutdown::Quiescent => "quiescent",
        culprit_protocol::SourceShutdown::Unconfirmed => "unconfirmed",
    }
}

#[cfg(test)]
pub(crate) fn scan_provider(pool: std::sync::Arc<crate::conn::Pool>, host: &str, port: u16) -> crate::MssqlProvider {
    crate::MssqlProvider {
        pool,
        endpoint_host: host.into(),
        endpoint_port: port,
        environment: culprit_model::Environment::Development,
    }
}
