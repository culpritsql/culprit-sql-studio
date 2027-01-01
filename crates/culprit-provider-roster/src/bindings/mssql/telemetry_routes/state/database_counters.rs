use super::super::*;
use super::fixtures::*;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{coverage::SourceState, error_detail::CollectionStop};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::resources::performance;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::DatabasePerformanceCounters,
        ))),
        budget: CollectionBudget::default(),
    }
}

fn replies() -> Replies {
    vec![
        Ok(vec![edition(3)]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority(3, "2020-01-01T06:00:00Z", true)]),
        Ok(vec![clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure()]),
        Ok(database_counter_frames()),
        Ok(vec![clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![local_authority(3, "2020-01-01T06:00:02Z", true)]),
    ]
}

#[tokio::test]
async fn original_database_counter_state_composes_header_fits_source_and_exports() {
    let request = request();
    let (mut source, trace) = source(replies(), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let context = performance::recorded_read(&description).map(|read| read.into_context()).unwrap();
    assert_eq!(context.database_writable, Some(true));
    assert!(context.target.database().unwrap().incarnation.is_none());
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.sources.len(), 1);
    assert_eq!(snapshot.sources[0].state, SourceState::Collected);
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 1);
    let TelemetryRecord::Operational(Observation { body: ObservationBody::CounterSet(sample), .. }) = &rows[0] else {
        panic!("database counter set")
    };
    assert_eq!(sample.counters.len(), 3);
    let SourcePartition::InstanceLocal { epoch: Some(epoch), .. } = &context.partition else { panic!() };
    assert_eq!(&sample.key().unwrap(), epoch);
    export_roundtrip(&description, "original", rows[0].clone());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn partial_or_denied_database_counter_retains_header_and_verifies() {
    for denied in [false, true] {
        let mut rows = replies();
        rows[6] = if denied {
            Ok(vec![replace(&database_counter_frames()[0], &[("catalog_visible", Val::Int(0))])])
        } else {
            Ok(database_counter_frames().into_iter().take(2).collect())
        };
        let (mut source, _) = source(rows, &request(), Some(1));
        let description = source.describe().await.unwrap();
        let coverage = &description.observation.snapshot().unwrap().sources[0];
        assert_eq!(coverage.state, if denied { SourceState::Unavailable } else { SourceState::Partial });
        assert!(!coverage.complete_scope);
        if denied {
            assert_eq!(
                coverage.missing_rows_message().unwrap().render(),
                "The login doesn't have the right VIEW SERVER PERFORMANCE STATE + VIEW ANY DATABASE (SQL Server 2022+) or \
                 VIEW SERVER STATE + VIEW ANY DATABASE (SQL Server 2012-2019), which this read needs."
            );
        }
        assert!(performance::recorded_read(&description).map(|read| read.into_context()).is_ok());
        assert_eq!(
            drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(),
            usize::from(!denied)
        );
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_change_and_tight_query_cap_withhold_database_counter_verification() {
    for change in ["database", "process", "role", "connection", "clock"] {
        let mut rows = replies();
        match change {
            "database" => {
                rows[10] = Ok(vec![replace(
                    &local_authority(3, "2020-01-01T06:00:02Z", true),
                    &[("database_guid", Val::Text("other".into()))],
                )])
            }
            "process" => rows[9] = Ok(vec![instance_epoch(101)]),
            "role" => {
                rows[10] = Ok(vec![replace(
                    &local_authority(3, "2020-01-01T06:00:02Z", true),
                    &[("updateability", Val::Text("READ_ONLY".into()))],
                )])
            }
            "clock" => rows[10] = Ok(vec![local_authority(3, "2019-01-01T00:00:00Z", true)]),
            _ => {}
        }
        let (mut source, trace) = source(rows, &request(), Some(1));
        if change == "connection" {
            trace.change_generation_at(9);
        }
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{change}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let mut tight = request();
    tight.budget.max_queries = 11;
    let (mut source, _) = source(replies(), &tight, Some(1));
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 10);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
