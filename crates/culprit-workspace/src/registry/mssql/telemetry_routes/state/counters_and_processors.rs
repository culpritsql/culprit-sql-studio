use super::super::*;
use super::fixtures::*;
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::WaitCounterBinding;
use culprit_model::{
    MeasurementScope, coverage::SourceState, error::ErrorCode, error_detail::CollectionStop,
    identity::SharedResourceKind, time::ResetMarker,
};
use culprit_mssql::resources::numa_nodes::MssqlNumaNodeKind;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, SourceShutdown, TelemetrySemantics, TelemetryStream,
};

pub(in super::super) fn pool_memory_failure_replies(after: NativeRow) -> Replies {
    vec![
        Ok(vec![edition(5)]),
        Ok(vec![pool_member()]),
        Ok(vec![pool_process_start()]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![pool_pressure("2020-01-01T06:02:00Z")]),
        Ok(vec![oom_row(), oom_row()]),
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![after]),
    ]
}

#[cfg(feature = "collector")]
pub(in super::super) fn instance_memory_failure_replies() -> Replies {
    let managed = |at: &str| replace(&scripted::metadata_of(8), &[("observed_at", Val::Text(at.into()))]);
    vec![
        Ok(vec![managed("2020-01-01T06:02:00Z")]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![edition(8)]),
        Ok(vec![oom_row()]),
        Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![managed("2020-01-01T06:02:02Z")]),
        Ok(vec![instance_epoch(100)]),
    ]
}

pub(in super::super) fn instance_wait_replies(edition: i64) -> Replies {
    let member =
        |edition: i64, at: &str| replace(&scripted::metadata_of(edition), &[("observed_at", Val::Text(at.into()))]);
    vec![
        Ok(vec![member(edition, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![clock(false, "2020-01-01T06:00:01Z")]),
        Ok(vec![wait_row("WRITELOG", 9_007_199_254_740_993), wait_row("SLEEP_TASK", 10)]),
        Ok(vec![clock(false, "2020-01-01T06:00:02Z")]),
        Ok(vec![member(edition, "2020-01-01T06:00:03Z")]),
        Ok(vec![instance_epoch(100)]),
    ]
}

pub(in super::super) fn pool_wait_replies() -> Replies {
    vec![
        Ok(vec![edition(5)]),
        Ok(vec![pool_current_member("2020-01-01T06:00:00Z")]),
        Ok(vec![clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![pool_pressure("2020-01-01T06:00:01Z")]),
        Ok(vec![wait_row("WRITELOG", 5)]),
        Ok(vec![pool_current_member("2020-01-01T06:00:02Z")]),
        Ok(vec![pool_current_member("2020-01-01T06:00:03Z")]),
    ]
}

#[tokio::test]
async fn memory_failures_paginate_frozen_multiset_and_enforce_budget_and_selection() {
    let request = |max_queries: u32| CollectionRequest {
        subject: pool_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::MemoryFailures,
        ))),
        budget: CollectionBudget { page_rows: 1, max_queries, ..Default::default() },
    };

    let (mut source, _) = source(pool_memory_failure_replies(pool_member()), &request(9), Some(1));
    let description = source.describe().await.unwrap();
    assert!(matches!(description.target, CollectionTarget::Shared(ref t) if t.kind == SharedResourceKind::Pool));
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.dataset, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::MemoryFailures)));
    assert_eq!(snapshot.records, 2);
    assert_eq!(snapshot.sources[0].state, SourceState::Collected);
    let mut positions = Vec::new();
    let mut keys = Vec::new();
    let mut cursor = None;
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(records.len(), 1);
        for record in records {
            let TelemetryRecord::Operational(observation) = record else { panic!() };
            keys.push(observation.key);
            let ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlOutOfMemory(fact),
            )) = observation.body
            else {
                panic!()
            };
            positions.push(fact.position);
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(positions, [0, 1]);
    assert_ne!(keys[0], keys[1]);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let (mut tight, _) = super::super::source(pool_memory_failure_replies(pool_member()), &request(8), Some(1));
    tight.describe().await.unwrap();
    drain_stream(tight.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(CollectionStop::from_error(&tight.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(tight.query_count(), 7);
    assert_eq!(tight.close().await, SourceShutdown::Quiescent);

    for after in [
        replace(&pool_member(), &[("pool_name", Val::Text("changed-pool".into()))]),
        replace(&pool_member(), &[("physical_incarnation", Val::Text("changed-process".into()))]),
    ] {
        let (mut changed, _) = super::super::source(pool_memory_failure_replies(after), &request(9), Some(1));
        changed.describe().await.unwrap();
        drain_stream(changed.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(changed.finish().await.unwrap(), SourceCompletion::Changed);
        assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    }

    let (driver, _) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    let refused = CollectionRequest {
        subject: pool_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::Tuning,
        ))),
        budget: CollectionBudget::default(),
    };
    assert!(MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&refused)).is_err());
}

#[tokio::test]
async fn numa_nodes_header_and_partial_denial_verify_through_installed_binding() {
    let request = |total: u32| CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::NumaNodes,
        ))),
        budget: CollectionBudget { max_queries: total, page_rows: 2, ..Default::default() },
    };
    let replies = |deny_cpu: bool, changed: bool, final_at: &str| -> Replies {
        let mut rows = vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![clock(false, "2020-01-01T06:02:00Z")]),
        ];
        if deny_cpu {
            rows.push(Err(scripted::refusal(ErrorCode::PermissionDenied, 300)));
        } else {
            rows.extend([Ok(numa_layout(MssqlNumaNodeKind::Cpu)), Ok(vec![numa_row(MssqlNumaNodeKind::Cpu)])]);
        }
        rows.extend([
            Ok(numa_layout(MssqlNumaNodeKind::Memory)),
            Ok(vec![numa_row(MssqlNumaNodeKind::Memory)]),
            Ok(vec![clock(false, "2020-01-01T06:02:01Z")]),
            Ok(vec![replace(
                &instance_metadata(),
                &[("process_id", Val::Int(if changed { 43 } else { 42 })), ("observed_at", Val::Text(final_at.into()))],
            )]),
            Ok(vec![instance_epoch(100)]),
        ]);
        rows
    };

    let (mut source, _) = source(replies(false, false, "2020-01-01T06:02:01Z"), &request(11), Some(1));
    let description = source.describe().await.unwrap();
    assert!(numa_node_header_is_valid(&description));
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let (mut denied, _) = super::super::source(replies(true, false, "2020-01-01T06:02:01Z"), &request(11), Some(1));
    let description = denied.describe().await.unwrap();
    let rows = drain_stream(denied.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 1);
    let sources = &description.observation.snapshot().unwrap().sources;
    assert_eq!(sources[0].state, SourceState::Unavailable);
    assert_eq!(sources[1].state, SourceState::Collected);
    assert_eq!(denied.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(denied.close().await, SourceShutdown::Quiescent);

    let (mut changed, _) =
        super::super::source(replies(false, false, "2020-01-01T06:02:00.9999999Z"), &request(11), Some(1));
    changed.describe().await.unwrap();
    drain_stream(changed.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(changed.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn process_cpu_header_and_observation_fit_verify_through_installed_binding() {
    let request = |total: u32| CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::ProcessCpu,
        ))),
        budget: CollectionBudget { max_queries: total, page_rows: 2, ..Default::default() },
    };
    let replies = || -> Replies {
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![clock(false, "2020-01-01T06:00:00Z")]),
            Ok(vec![processor_row()]),
            Ok(vec![cpu_pool_row()]),
            Ok(vec![cpu_history_row()]),
            Ok(vec![clock(false, "2020-01-01T06:00:01Z")]),
            Ok(vec![replace(&instance_metadata(), &[("observed_at", Val::Text("2020-01-01T06:00:02Z".into()))])]),
            Ok(vec![instance_epoch(100)]),
        ]
    };

    let (mut source, _) = source(replies(), &request(10), Some(1));
    let description = source.describe().await.unwrap();
    assert!(cpu_profile_header_is_valid(&description));
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 7);
    for row in &rows {
        let TelemetryRecord::Operational(point) = row else { panic!("CPU profile operational rows") };
        assert!(
            description
                .accepts_processor_row(culprit_mssql::resources::processor_capture::ProcessorRead::ProcessCpu, point)
        );
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 9);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    for subject in [CollectionSubject::Database, pool_subject()] {
        let mut invalid = request(10);
        invalid.subject = subject;
        assert!(invalid.validate().is_err());
    }
}

#[tokio::test]
async fn instance_and_pool_wait_counters_compose_snapshot_and_semantics() {
    let instance_req = CollectionRequest {
        subject: instance_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
        budget: CollectionBudget { max_queries: 8, page_rows: 2, ..Default::default() },
    };

    for ed in [2, 3, 4, 8] {
        let (mut source, trace) = source(instance_wait_replies(ed), &instance_req, Some(1));
        let original = source.describe().await.unwrap();
        assert!(original.matches_request(&instance_req).is_ok());
        assert_eq!(original.source, "shared-wait-counter-state");
        assert!(original.is_partition_qualified());
        let context = original.snapshot_read_context().unwrap();
        assert!(context.database_writable.is_none());
        let records = drain_stream(source.as_mut(), TelemetryStream::WaitCounterSamples).await;
        assert_eq!(records.len(), 2);
        let counters = records
            .iter()
            .map(|record| {
                let exported = export_roundtrip(&original, &format!("native-instance-waits-{ed}"), record.clone());
                let TelemetryRecord::WaitCounter(row) = exported.record else { panic!() };
                assert_eq!(row.scope, MeasurementScope::Server);
                assert_eq!(row.reset, ResetMarker::Unknown);
                row
            })
            .collect::<Vec<_>>();
        assert_eq!(counters[0].wait_time_ms, culprit_model::Counter::new(9_007_199_254_740_993));
        assert!(original.wait_counter_snapshot(counters, true).unwrap().is_valid());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }

    for denied in [false, true] {
        let mut data = instance_wait_replies(8);
        data[3] = if denied { Err(scripted::refusal(ErrorCode::PermissionDenied, 300)) } else { Ok(vec![]) };
        let (mut source, _) = source(data, &instance_req, Some(1));
        let original = source.describe().await.unwrap();
        assert!(drain_stream(source.as_mut(), TelemetryStream::WaitCounterSamples).await.is_empty());
        assert!(original.wait_counter_snapshot(vec![], true).unwrap().is_valid());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let (mut unconfirmed, trace) = source(instance_wait_replies(3), &instance_req, Some(1));
    trace.unconfirmed_shutdown();
    unconfirmed.describe().await.unwrap();
    drain_stream(unconfirmed.as_mut(), TelemetryStream::WaitCounterSamples).await;
    assert_eq!(unconfirmed.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(trace.close_count(), 1);
    assert!(unconfirmed.read_page(TelemetryStream::WaitCounterSamples, None).await.is_err());

    assert_eq!(TelemetryStream::WaitCounterSamples.semantics(), TelemetrySemantics::CumulativeCounter);

    let pool_req = CollectionRequest {
        subject: pool_subject(),
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
        budget: CollectionBudget { max_queries: 8, ..Default::default() },
    };
    let (mut pool_src, _) = source(pool_wait_replies(), &pool_req, Some(1));
    let original = pool_src.describe().await.unwrap();
    let authority = mssql_pool_current_authority(&original).unwrap().unwrap();
    assert_eq!(authority.before.database_id, 7);
    assert_eq!(authority.before.observed_at, "2020-01-01T06:00:00.000000000Z");
    let context = original.snapshot_read_context().unwrap();
    assert_eq!(context.observed_from, "2020-01-01T06:00:01.000000000Z");
    assert_eq!(context.observed_until, "2020-01-01T06:00:02.000000000Z");
    assert_eq!(context.database_writable, Some(true));
    let rows = drain_stream(pool_src.as_mut(), TelemetryStream::WaitCounterSamples).await;
    let TelemetryRecord::WaitCounter(row) = &rows[0] else { panic!() };
    assert_eq!(row.scope, MeasurementScope::Pool);
    assert_eq!(row.reset, ResetMarker::Unknown);
    assert!(row.fits_source(&original));
    assert_eq!(pool_src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(pool_src.close().await, SourceShutdown::Quiescent);
}
