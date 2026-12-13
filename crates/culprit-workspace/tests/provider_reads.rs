use culprit_portable_roster::engine_ids;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use culprit_model::error_detail::StatementProblem;
use culprit_model::{
    EngineId,
    error::{Error, ErrorCode, ErrorDetail, Result},
    t,
};
use culprit_protocol::connection::{ConnectionEndpoint, ConnectionSpec, ConnectionTransport};

#[derive(Default)]
struct UnavailableRoute(AtomicUsize);

#[async_trait::async_trait]
impl ConnectionTransport for UnavailableRoute {
    async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Error::new(ErrorCode::ConnectionFailed, "offline test route"))
    }
}

async fn assert_read_boundary(engine: EngineId, non_read: &str, extra_batches: &[&str]) {
    let route = Arc::new(UnavailableRoute::default());
    let provider = culprit_workspace::registry::provider(&ConnectionSpec {
        engine: Some(engine.clone()),
        host: "db.invalid".into(),
        user: Some("reader".into()),
        transport: Some(route.clone()),
        ..Default::default()
    })
    .unwrap();
    for sql in ["UPDATE orders SET total = 0", non_read] {
        for result in [provider.run(sql, 1).await, provider.preview(sql, 1).await] {
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::PermissionDenied, "{engine:?}: {error}");
            assert_eq!(error.message, t!("engine.execution.reads_only"));
            assert_eq!(error.hint, Some(t!("engine.execution.reads_only_hint")));
        }
    }
    for sql in std::iter::once("SELECT 1; SELECT 2").chain(extra_batches.iter().copied()) {
        for result in [provider.run(sql, 1).await, provider.preview(sql, 1).await] {
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidInput, "{engine:?}: {error}");
            assert_eq!(error.detail, Some(ErrorDetail::Statement(StatementProblem::Multiple)));
        }
    }
    assert_eq!(route.0.load(Ordering::SeqCst), 0);

    let catalog = provider.editor_catalog_queries().unwrap();
    for sql in [catalog.columns, catalog.databases] {
        assert_eq!(provider.run(sql, 1).await.unwrap_err().code, ErrorCode::ConnectionFailed);
    }
    assert!(route.0.load(Ordering::SeqCst) >= 2);
}

#[cfg(feature = "mssql")]
#[tokio::test]
async fn sql_server_rejects_non_reads_before_connecting() {
    assert_read_boundary(
        engine_ids::MSSQL,
        "SELECT NEXT VALUE FOR order_numbers",
        &["COMMIT; UPDATE orders SET total = 0"],
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_rejects_non_reads_before_connecting() {
    assert_read_boundary(engine_ids::POSTGRES, "SELECT pg_notify('orders', 'ready')", &[]).await;
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn mysql_rejects_non_reads_before_connecting() {
    assert_read_boundary(engine_ids::MYSQL, "SELECT GET_LOCK('orders', 0)", &[]).await;
}
