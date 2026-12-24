use super::*;
use crate::resources::pool::test_support::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::{NativeIdentity, SharedResourceIdentity};
use culprit_mssql_knowledge::resources::reads::history::fixture::inventory_row;
use culprit_mssql_knowledge::resources::reads::history::pool::fixture::row;

fn subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("fixture-pool"),
        },
    }
}

fn edition() -> crate::read::ReadResult<Vec<Rec>> {
    Ok(vec![Rec::of(&[("edition", Val::Int(5))])])
}

fn reader(replies: Vec<crate::read::ReadResult<Vec<Rec>>>) -> fixtures::Reader<PoolScope> {
    fixtures::bind(FakeRead::new(replies), subject(), CollectionBudget::default(), PoolScope)
}

fn scheduled_pool(
    io: FakeRead,
    budget: CollectionBudget,
    active: impl Fn() -> bool + Send + Sync + 'static,
) -> fixtures::Reader<PoolScope> {
    let CollectionSubject::Shared { resource } = subject() else { unreachable!() };
    let approval = crate::telemetry::scripted_profile::builtin(
        CollectionTarget::Shared(resource),
        culprit_protocol::SourcePartition::Target,
        None,
        active,
    );
    fixtures::bind(io.with_generation(1).with_binding(approval.guard().clone()), subject(), budget, PoolScope)
}

fn pressure(cpu: f64) -> Rec {
    replace(
        &crate::resources::pool::test_support::pressure("2020-01-01T06:02:00Z"),
        &[("avg_instance_cpu_percent", Val::Float(cpu))],
    )
}

fn pool_replies(anchor: Rec) -> FakeRead {
    FakeRead::new(vec![
        edition(),
        Ok(vec![identity_row()]),
        Ok(vec![pressure(15.0)]),
        Ok(vec![inventory_row()]),
        Ok(vec![identity_row()]),
        Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:30Z")]),
        Ok(vec![anchor]),
        Ok(vec![inventory_row()]),
    ])
}

/// The approved history of a pool that stays the same.
pub(super) fn approved(budget: CollectionBudget) -> fixtures::Reader<PoolScope> {
    scheduled_pool(pool_replies(identity_row()), budget, || true)
}

#[tokio::test]
async fn automatic_pool_history_requires_fresh_pool_pressure_before_inventory() {
    for (sample, reason) in [
        (pressure(70.0), CollectionStop::Pressure),
        (
            replace(&pressure(1.0), &[("sample_at", Val::Text("2020-01-01T06:00:00Z".into()))]),
            CollectionStop::PressureUnavailable,
        ),
    ] {
        let io = FakeRead::new(vec![edition(), Ok(vec![identity_row()]), Ok(vec![sample])]);
        let mut source = scheduled_pool(io, CollectionBudget::default(), || true);
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), reason);
        assert_eq!(source.query_count(), 3);
        assert!(source.read.session().calls[2].sql.contains("sys.dm_elastic_pool_resource_stats"));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn automatic_history_checks_the_same_pool_anchor_and_live_authority_until_completion() {
    use std::sync::atomic::{AtomicBool, Ordering};
    for (moved, retired) in [(false, false), (true, false), (false, true)] {
        let anchor = if moved {
            replace(&identity_row(), &[("pool_name", Val::Text("different-pool".into()))])
        } else {
            identity_row()
        };
        let io = pool_replies(anchor);
        let active = Arc::new(AtomicBool::new(true));
        let approved = active.clone();
        let mut source = scheduled_pool(io, CollectionBudget::default(), move || approved.load(Ordering::Acquire));
        source.observe().await.unwrap();
        active.store(!retired, Ordering::Release);
        let page = source.read_page(TelemetryStream::ResourceSamples, None).await;
        if retired {
            assert!(page.is_err());
            assert_eq!(source.query_count(), 4);
        } else {
            assert!(matches!(page, Ok(ResourceHistoryPage::Page { records, .. }) if records.len() == 2));
            assert_eq!(source.recheck().await.unwrap(), !moved);
            assert_eq!(source.query_count(), if moved { 7 } else { 8 });
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn explicit_pool_capture_uses_the_common_lifecycle_without_a_synthetic_database_or_replica() {
    let mut source = reader(vec![
        edition(),
        Ok(vec![identity_row()]),
        Ok(vec![inventory_row()]),
        Ok(vec![identity_row()]),
        Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:30Z")]),
        Ok(vec![identity_row()]),
        Ok(vec![inventory_row()]),
    ]);
    let header = source.observe().await.unwrap();
    assert!(matches!(header.target, CollectionTarget::Shared(_)));
    let ResourceHistoryInventory::Pool(history) = &header.inventory else { panic!("expected pool resource history") };
    assert_eq!(history.nominal_period_ms, None);
    let ResourceHistoryPage::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap()
    else {
        panic!("expected sample page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 2);
    for row in records {
        let ResourceHistorySample::Pool(sample) = &row else { panic!("expected pool sample") };
        assert!(row.is_valid());
        assert!(!sample.metrics().is_empty());
    }
    assert!(source.recheck().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.read.session().closed, 1);
}

#[tokio::test]
async fn a_wrong_pool_or_namespace_stops_before_history_is_read() {
    for (column, value) in [("pool_name", "another-pool"), ("server_name", "another-server")] {
        let mut source =
            reader(vec![edition(), Ok(vec![replace(&identity_row(), &[(column, Val::Text(value.into()))])])]);
        let error = source.observe().await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 2);
        assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
        assert_eq!(source.query_count(), 2);
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn membership_moves_are_rechecked_before_each_page_and_recreated_member_storage_prevents_publication() {
    let moved = replace(&identity_row(), &[("pool_name", Val::Text("another-pool".into()))]);
    let mut source = reader(vec![edition(), Ok(vec![identity_row()]), Ok(vec![inventory_row()]), Ok(vec![moved])]);
    source.observe().await.unwrap();
    assert!(source.read_page(TelemetryStream::ResourceSamples, None).await.is_err());
    assert_eq!(source.query_count(), 4);
    assert!(!source.read.session().calls.iter().any(|call| call.sql.contains("SELECT TOP (@P1)")));

    let changed = replace(&identity_row(), &[("physical_incarnation", Val::Text("replacement-storage".into()))]);
    let mut source = reader(vec![
        edition(),
        Ok(vec![identity_row()]),
        Ok(vec![inventory_row()]),
        Ok(vec![identity_row()]),
        Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:30Z")]),
        Ok(vec![changed]),
    ]);
    source.observe().await.unwrap();
    source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap();
    assert!(!source.recheck().await.unwrap());
    assert_eq!(source.query_count(), 6);
}

#[tokio::test]
async fn native_head_lag_waits_for_the_exact_window_without_reading_sample_payloads() {
    let lagging = replace(&inventory_row(), &[("available_until", Val::Text("2020-01-01T06:00:30Z".into()))]);
    let mut source = reader(vec![edition(), Ok(vec![identity_row()]), Ok(vec![lagging])]);
    source.observe().await.unwrap();
    assert!(matches!(
        source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap(),
        ResourceHistoryPage::Stopped(CollectionStop::SourceNotReady)
    ));
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
