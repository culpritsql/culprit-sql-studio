use super::*;
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::SourcePartition;

fn frame(target: CollectionTarget, pool: bool) -> CounterFrame {
    CounterFrame {
        context: NativeReadContext {
            target,
            partition: SourcePartition::Target,
            database_writable: None,
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
        },
        pool: pool.then(|| {
            let pool_id = SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("server"),
                native: NativeIdentity::new("pool-a"),
            };
            let point = |at: &str| crate::resources::pool::MssqlPoolCurrentPoint {
                pool: pool_id.clone(),
                member: NativeIdentity::new("member-1"),
                database_id: 5,
                database_name: "shop".into(),
                engine_edition: 5,
                native_tier: Some("GeneralPurpose".into()),
                server_performance_state: Some(true),
                database_writable: true,
                observed_at: at.into(),
            };
            MssqlPoolCurrentAuthority {
                before: point("2026-01-01T00:00:00Z"),
                after: point("2026-01-01T00:00:01Z"),
                native: None,
                process: None,
            }
        }),
        coverage: StateSourceCoverage::collected("waits".into(), 0),
        rows: Vec::new(),
    }
}

#[test]
fn the_authority_of_a_pool_names_the_capture_and_no_database_has_one() {
    let db = CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None));
    let shared = CollectionTarget::Shared(SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("ns"),
        native: NativeIdentity::new("inst"),
    });

    assert_eq!(frame(db.clone(), false).capture_source(), Some(WAIT_COUNTERS_CAPTURE_SOURCE));
    assert_eq!(frame(db, true).capture_source(), None);
    assert_eq!(frame(shared.clone(), false).capture_source(), Some(SHARED_WAIT_COUNTERS_CAPTURE_SOURCE));
    assert_eq!(frame(shared, true).capture_source(), Some(crate::resources::pool::MSSQL_POOL_CURRENT_SOURCE));
}

#[tokio::test]
async fn the_owner_of_the_counters_is_the_pool_or_the_instance_that_was_asked_about() {
    use crate::{
        instance::fixture::{epoch, metadata},
        resources::reads::history::pool,
        session::scripted::FakeRead,
    };
    let at = "2026-01-01T00:00:00Z";
    let mut server = FakeRead::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)])]);
    let instance = crate::instance::read(&mut server).await.unwrap().0.identity;
    let mut member = FakeRead::new(vec![Ok(vec![pool::fixture::current_member(at)])]);
    let pool = pool::CurrentContext::read(&mut member).await.unwrap().point.pool;
    let owner = |resource: &SharedResourceIdentity, replies| {
        let subject = CollectionSubject::Shared { resource: resource.clone() };
        let capture =
            Capture { subject, max_rows: 1, host: "fixture.invalid".into(), port: 1433, profile: None, observed: None };
        async move { capture.owner(&mut FakeRead::new(replies)).await.unwrap() }
    };
    let of_instance = owner(&instance, vec![Ok(vec![metadata()]), Ok(vec![epoch(100)])]).await;
    assert!(matches!(of_instance, Identity::Instance(_)));
    let azure = crate::instance::fixture::azure_metadata();
    let of_pool = owner(&pool, vec![Ok(vec![azure]), Ok(vec![pool::fixture::current_member(at)])]).await;
    assert!(matches!(of_pool, Identity::PoolCurrent(_)));
}
