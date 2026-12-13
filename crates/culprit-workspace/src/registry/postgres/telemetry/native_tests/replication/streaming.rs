use super::support::*;
use culprit_core::telemetry::PostgresReplicationGauge;
use culprit_core::telemetry::*;
use culprit_model::resources::ReplicaRole;
use culprit_model::{replication::NativeReplicationSample, runtime_measurement::MeasurementValue};
use culprit_protocol::replication_pressure::ReplicationSource;
use futures_util::FutureExt;
use std::{collections::BTreeMap, time::Duration};

fn counter(sample: &NativeReplicationSample, key: &str) -> f64 {
    match &sample.measurements.counters.iter().find(|counter| counter.key == key).unwrap().value {
        MeasurementValue::Real(value) => *value,
        MeasurementValue::Integer(value) => value.parse().unwrap(),
    }
}

fn sender_for<'a>(snapshot: &'a ReplicationSnapshot, application: &str) -> &'a NativeReplicationSample {
    let mut matches = snapshot
        .observations
        .iter()
        .filter(|row| row.source == "pg_stat_replication")
        .map(native_sample)
        .filter(|sample| sample.measurements.properties.get("name").map(String::as_str) == Some(application));
    let sample = matches.next().expect("the owned streaming sender must be visible");
    assert!(matches.next().is_none(), "one exact owned standby application");
    sample
}

#[tokio::test]
#[ignore = "requires the explicit nonce-owned PostgreSQL primary/standby topology"]
async fn real_streaming_sender_receiver_and_slot_share_native_identity_across_scan_and_capture() {
    run_case(|fixture| {
        async move {
            let _barrier = fixture.create_role("streaming", true).await;
            let primary_spec = fixture.primary_spec.copy_with_credentials();
            let standby_spec = fixture.standby_spec.copy_with_credentials();
            let (primary, _, visible) = fixture.scan(&primary_spec).await;
            assert!(visible);
            let sender = sender_for(&primary, &fixture.application);
            assert_eq!(sender.measurements.properties["state"], "streaming");
            assert!(sender.session.is_some());
            for position in ["current_lsn", "sent_lsn", "write_lsn", "flush_lsn", "replay_lsn"] {
                assert!(sender.measurements.properties.contains_key(position), "{position}");
            }
            let slot_name = sender.slot_name.as_ref().expect("the owned standby must use its physical slot");
            let slot = primary
                .observations
                .iter()
                .filter(|row| row.source == "pg_replication_slots")
                .map(native_sample)
                .find(|sample| sample.slot_name.as_ref() == Some(slot_name))
                .unwrap();
            assert_eq!(slot.measurements.properties["slot_type"], "physical");
            assert_eq!(slot.measurements.properties["active"], "true");
            assert_eq!(slot.session, sender.session, "link only the actually observed PID plus backend generation");
            assert!(
                !slot.measurements.properties.contains_key("confirmed_flush_lsn"),
                "physical slots do not invent logical confirmation"
            );
            let columns = fixture.slot_columns().await;
            let availability: BTreeMap<String, bool> =
                serde_json::from_str(&slot.measurements.properties["column_availability"]).unwrap();
            for (column, available) in &availability {
                assert_eq!(*available, columns.contains(column), "native column {column}");
                if !available {
                    assert!(!slot.measurements.properties.contains_key(column));
                    assert!(slot.measurements.counters.iter().all(|counter| counter.key != *column));
                }
            }
            assert_eq!(availability["two_phase_at"], fixture.version >= 180_000);
            assert_eq!(availability["synced"], fixture.version >= 170_000);

            let (standby, _, visible) = fixture.scan(&standby_spec).await;
            assert!(visible);
            let receiver = point(&standby.observations, "pg_recovery");
            assert_eq!(receiver.measurements.properties["receiver"], "streaming");
            assert_eq!(receiver.slot_name.as_ref(), Some(slot_name));
            assert!(receiver.session.is_none());
            assert!(
                receiver.unresolved_session_id.is_some(),
                "the receiver view supplies a PID without backend generation"
            );
            for field in [
                "receive_lsn",
                "replay_lsn",
                "written_lsn",
                "flushed_lsn",
                "last_msg_send_time",
                "last_msg_receipt_time",
                "latest_end_lsn",
                "latest_end_time",
            ] {
                assert!(receiver.measurements.properties.contains_key(field), "real receiver field {field}");
            }
            assert!(
                !receiver.measurements.properties.contains_key("receiver_received_lsn"),
                "the modern view does not fabricate the older combined column"
            );

            let (manifest, records) = fixture.capture(&primary_spec).await;
            let description = manifest.description.as_ref().unwrap();
            if description.observation.snapshot_acquisition_context().is_some() {
                assert!(description.replication_trend_context().is_some());
                let gauges =
                    records.iter().flat_map(|row| description.replication_samples(&row.record)).collect::<Vec<_>>();
                assert!(
                    gauges.iter().any(|sample| sample.gauge
                        == ReplicationGauge::Postgres(PostgresReplicationGauge::RetainedWal)
                        && &sample.subject == slot_name)
                );
                assert!(
                    gauges.iter().any(|sample| sample.gauge
                        == ReplicationGauge::Postgres(PostgresReplicationGauge::SenderReplayBytes))
                );
            }
            let captured =
                ReplicationSnapshot::from_source(manifest.description.as_ref().unwrap(), rows(&records)).unwrap();
            let captured_sender = sender_for(&captured, &fixture.application);
            assert_eq!(captured_sender.key, sender.key);
            assert_eq!(captured_sender.session, sender.session);
            assert!(captured.observations.iter().any(|row| row.fact.key() == slot.key));
            let (manifest, records) = fixture.capture(&standby_spec).await;
            let captured =
                ReplicationSnapshot::from_source(manifest.description.as_ref().unwrap(), rows(&records)).unwrap();
            assert_eq!(point(&captured.observations, "pg_recovery").key, receiver.key);
            for sample in captured.observations.iter().map(native_sample) {
                assert!(
                    sample
                        .measurements
                        .counters
                        .iter()
                        .all(|counter| counter.reset == culprit_model::time::ResetMarker::Unknown)
                );
            }
            assert!(
                crate::registry::postgres::recipes::declarations()
                    .iter()
                    .any(|recipe| recipe.id == "postgres.replication"
                        && recipe.admission == RecipeAdmission::Unqualified)
            );
        }
        .boxed_local()
    })
    .await;
}

#[tokio::test]
#[ignore = "requires the explicit nonce-owned PostgreSQL primary/standby topology"]
async fn an_idle_replayed_commit_gets_older_without_becoming_a_replay_latency_measurement() {
    run_case(|fixture| {
        async move {
            let _barrier = fixture.create_role("idle", true).await;
            let standby = fixture.standby_spec.copy_with_credentials();
            let (before, replicas, _) = fixture.scan(&standby).await;
            let first = point(&before.observations, "pg_recovery");
            let commit = first.measurements.properties["last_replay_commit_at"].clone();
            let age = counter(first, "since_replay");
            assert_eq!(
                replicas
                    .iter()
                    .find(|replica| replica.role == ReplicaRole::ThisServer)
                    .expect("native standby projection")
                    .lag_seconds,
                None
            );
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            let (after, replicas, _) = fixture.scan(&standby).await;
            let second = point(&after.observations, "pg_recovery");
            assert_eq!(second.measurements.properties["last_replay_commit_at"], commit);
            assert!(
                counter(second, "since_replay") > age + 0.5,
                "a real idle commit age must advance independently of replay latency"
            );
            assert_eq!(
                replicas
                    .iter()
                    .find(|replica| replica.role == ReplicaRole::ThisServer)
                    .expect("native standby projection")
                    .lag_seconds,
                None
            );
        }
        .boxed_local()
    })
    .await;
}

#[tokio::test]
#[ignore = "requires the smoke supervisor's disposable primary and standby"]
async fn incident_owner_cost_on_a_replication_slot() {
    run_case(|fixture| {
        async move {
            let spec = fixture.primary_spec.copy_with_credentials();
            for round in 0..6 {
                for candidate in [round % 2 == 0, round % 2 != 0] {
                    let mut limits = budget();
                    if candidate {
                        limits.max_queries = 6;
                    }
                    let (manifest, rows) = fixture.capture_with_budget(&spec, limits).await;
                    let header = &manifest.description.as_ref().unwrap().observation;
                    assert_eq!(header.snapshot_acquisition_context().is_some(), candidate);
                    assert!(rows.iter().any(|row| matches!(&row.record,
                        TelemetryRecord::Replication(observation) if observation.source == "pg_replication_slots")));
                    let templates = &manifest.read_metrics.as_ref().unwrap().templates;
                    let elapsed = templates.iter().map(|m| m.client_elapsed_ms).sum::<f64>();
                    let charged = templates.iter().map(|m| m.charged_value_bytes.parse::<u64>().unwrap()).sum::<u64>();
                    let decoded = templates.iter().map(|m| m.rows_decoded.parse::<u64>().unwrap()).sum::<u64>();
                    eprintln!("slot-owner-cost candidate={candidate} queries={} rows={decoded} charged_bytes={charged} client_ms={elapsed:.3}", manifest.source_queries);
                }
            }
        }
        .boxed_local()
    })
    .await;
}
