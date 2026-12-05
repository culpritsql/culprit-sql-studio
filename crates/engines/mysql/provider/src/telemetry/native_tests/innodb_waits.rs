//! Verify that the ordinary operational capture exports the server's own counter windows.
use super::*;
use crate::connect::Flavor;
use culprit_mysql_knowledge::{innodb_waits::InnodbWait, operations::INNODB_METRICS};
use mysql_async::prelude::Queryable;

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn operational_capture_owns_the_innodb_wait_counters_and_the_native_window() {
    let provider = fixture();
    let mut connection = provider.connector.connect(crate::connect::Scope::Database).await.unwrap();
    let flavor = provider.connector.flavor();
    let version = provider.connector.version().unwrap();
    let member = match crate::native::instance::configuration_query(flavor, version) {
        Some(query) => {
            let raw: String = connection.query_first(format!("/* culprit */ {query}")).await.unwrap().unwrap();
            Some(crate::native::instance::resource(flavor, &raw).unwrap().telemetry_id().unwrap())
        }
        None => None,
    };
    let enabled = match flavor {
        Flavor::Mysql => "STATUS='enabled'",
        Flavor::Mariadb => "ENABLED=1",
    };
    let native: Vec<(String, bool, Option<String>, Option<String>)> = connection
        .query(format!(
            "/* culprit */ SELECT NAME,{enabled},DATE_FORMAT(TIME_ENABLED,'%Y-%m-%dT%H:%i:%sZ'),
         DATE_FORMAT(TIME_RESET,'%Y-%m-%dT%H:%i:%sZ') FROM information_schema.INNODB_METRICS
         WHERE NAME IN ('log_waits','buffer_pool_wait_free','lock_timeouts')"
        ))
        .await
        .unwrap();
    connection.disconnect().await.unwrap();
    let (description, records) = capture(&provider, SnapshotDataset::Operational).await;
    let header = description.observation.snapshot().unwrap();
    let bounds = ObservationBounds::new(&header.observed_from, &header.observed_until).unwrap();
    assert_eq!(native.len(), 3, "expected supported InnoDB metrics on the owned fixture");
    for (name, running, enabled_at, reset_at) in native {
        let set = records
            .iter()
            .find_map(|row| {
                let TelemetryRecord::Operational(row) = row else { return None };
                let culprit_core::ObservationBody::CounterSet(set) = &row.body else { return None };
                (row.source == INNODB_METRICS && set.identity.id == name).then_some(set)
            })
            .expect("mapped metric");
        assert_eq!(set.scope, culprit_core::MeasurementScope::Server);
        if !running {
            assert!(set.counters.is_empty());
            continue;
        }
        let canonical = |value: Option<String>| value.map(|v| canonical_time(&v).unwrap());
        let enabled_at = canonical(enabled_at);
        let reset_at = canonical(reset_at);
        assert_eq!(set.properties.get("counter_member"), member.as_ref());
        assert_eq!(set.properties.get("time_enabled"), enabled_at.as_ref());
        assert_eq!(set.properties.get("time_reset"), reset_at.as_ref());
        assert!(bounds.contains(&set.properties["counter_observed_at"]));
        let sample = set.counters.iter().find(|s| s.key == "count_reset").unwrap();
        assert_eq!(
            sample.reset,
            reset_at.or(enabled_at).map_or(culprit_core::ResetMarker::Unknown, culprit_core::ResetMarker::At)
        );
        assert!(sample.value.integer().is_some());
    }
}

#[tokio::test]
#[ignore = "requires the owned MySQL or MariaDB fixture with native member identity"]
async fn two_scheduled_metric_reads_explain_a_real_innodb_lock_timeout() {
    let provider = fixture();
    let nonce = std::env::var("CULPRIT_SMOKE_OWNER").unwrap();
    assert!(super::replication::valid_owner(&nonce));
    let mut holder = provider.connector.connect_unconfigured().await.unwrap();
    let mut waiter = provider.connector.connect_unconfigured().await.unwrap();
    for conn in [&mut holder, &mut waiter] {
        let hostname: String = conn.query_first("SELECT /* culprit */ @@hostname").await.unwrap().unwrap();
        assert_eq!(hostname, format!("culprit-smoke-mysql-{nonce}"));
        conn.query_drop("USE culprit_smoke").await.unwrap();
    }
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    };
    let directory = tempfile::tempdir().unwrap();
    let mut outbox = culprit_collector_host::outbox::Outbox::create(
        culprit_collector_host::capture::test_capture_admission(),
        &directory.path().join("outbox"),
        OutboxLimits::default(),
    )
    .unwrap();
    let before = capture::acquire(&mut outbox, fixture(), request.clone(), "lock-timeout").await;
    holder.query_drop("START TRANSACTION").await.unwrap();
    let locked: Option<u32> = holder.query_first("SELECT id FROM smoke_rows WHERE id=1 FOR UPDATE").await.unwrap();
    assert_eq!(locked, Some(1));
    waiter.query_drop("SET SESSION innodb_lock_wait_timeout=1").await.unwrap();
    waiter.query_drop("START TRANSACTION").await.unwrap();
    let outcome = waiter.query_drop("SELECT id FROM smoke_rows WHERE id=1 FOR UPDATE").await;
    waiter.query_drop("ROLLBACK").await.unwrap();
    holder.query_drop("ROLLBACK").await.unwrap();
    holder.disconnect().await.unwrap();
    waiter.disconnect().await.unwrap();
    assert!(matches!(outcome, Err(mysql_async::Error::Server(error)) if error.code == 1205));
    let after = capture::acquire(&mut outbox, fixture(), request, "lock-timeout").await;
    let earlier = before.original_evidence(&outbox).await;
    let latest = after.original_evidence(&outbox).await.with_counter_history(earlier.counter_frame()).unwrap();
    let description = after.manifest.description.as_ref().unwrap();
    let update = latest.observe(None, &[], &description.observation.snapshot().unwrap().observed_until).unwrap();
    let timeouts = update
        .revisions
        .iter()
        .filter_map(|revision| match revision.episode.signal.counter_interval()? {
            CounterIncidentInterval::Innodb(interval) if interval.wait == InnodbWait::LockTimeout => Some(interval),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [interval] = timeouts.as_slice() else { panic!("expected one lock-timeout incident") };
    assert_eq!(interval.increase(), Some(1));
    assert_eq!(interval.before.reference.capture, before.manifest.capture);
    assert_eq!(interval.after.reference.capture, after.manifest.capture);
}
