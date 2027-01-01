use super::*;
use crate::mssql::{EngineFact, MssqlFact};
use culprit_model::resources::{DataIoAccounting, ResourceLimitBasis};
use culprit_model::{
    MeasurementScope,
    error::{Error, ErrorCode},
    error_detail::CollectionStop,
    time::SourceContinuity,
};
use culprit_mssql::resources::readable_history::{
    MSSQL_READABLE_RESOURCE_HISTORY_SOURCE, MssqlReadableResourceLimitation, MssqlResourceReplicaRole,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

const LOGICAL: &str = "11111111-1111-1111-1111-111111111111";
const PHYSICAL: &str = "22222222-2222-2222-2222-222222222222";
const REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7288";

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::ResourceHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

fn governance() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("shop".into())),
        ("incarnation", Val::Text(LOGICAL.into())),
        ("physical_incarnation", Val::Text(PHYSICAL.into())),
        ("updateability", Val::Text("READ_ONLY".into())),
    ])
}

fn authority(at: &str) -> NativeRow {
    replace(
        &database_context(5),
        &[
            ("incarnation", Val::Text(LOGICAL.into())),
            ("physical_incarnation", Val::Text(PHYSICAL.into())),
            ("updateability", Val::Text("READ_ONLY".into())),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}

fn inventory(role: i64) -> NativeRow {
    replace(&inventory_row(), &[("replica_role", Val::Int(role))])
}

fn sample(at: &str, role: i64) -> NativeRow {
    replace(
        &database_sample_row(at),
        &[
            ("database_edition", Val::Text("Hyperscale".into())),
            ("replica_id", Val::Text(REPLICA.into())),
            ("replica_role", Val::Int(role)),
        ],
    )
}

fn replies(role: i64) -> Replies {
    vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
        Ok(vec![governance()]),
        Ok(vec![authority("2020-01-01T06:02:00Z")]),
        Ok(vec![inventory(role)]),
        Ok(vec![authority("2020-01-01T06:02:01Z")]),
        Ok(vec![sample("2020-01-01T06:00:15Z", role), sample("2020-01-01T06:00:30Z", role)]),
        Ok(vec![authority("2020-01-01T06:02:02Z")]),
        Ok(vec![authority("2020-01-01T06:02:03Z")]),
        Ok(vec![inventory(role)]),
    ]
}

async fn page(source: &mut TelemetrySource) -> culprit_model::Result<Vec<TelemetryRecord>> {
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::ResourceSamples, None).await?
    else {
        return Err(Error::new(ErrorCode::Internal, "expected page"));
    };
    assert!(next_cursor.is_none());
    Ok(records)
}

#[tokio::test]
async fn each_native_readonly_role_retains_history_without_rebinding_its_samples_to_the_current_member() {
    // 0 is a primary whose database somebody set to read-only.
    for role in [0, 1, 2, 3] {
        let (mut source, trace) = source(replies(role), &request(), Some(1));
        let description = source.describe().await.unwrap();
        assert_eq!(description.source, MSSQL_READABLE_RESOURCE_HISTORY_SOURCE);
        assert_eq!(description.partition, SourcePartition::Target);
        assert_eq!(description.continuity, SourceContinuity::Unverified);
        let SourceObservation::SampleHistory {
            scope: Some(EngineFact::Mssql(MssqlFact::MssqlReadableResources(history))),
            ..
        } = &description.observation
        else {
            panic!("expected readable resources scope")
        };
        assert!(history.is_valid() && history.current_reader.has_qualified_local_owner());
        assert!(history.limitations().contains(&MssqlReadableResourceLimitation::HistoricalMemberUnknown));
        let records = page(source.as_mut()).await.unwrap();
        for record in records {
            let TelemetryRecord::ResourceSample(ResourceSampleRecord::Portable(sample)) = &record else {
                panic!("expected portable resource sample")
            };
            assert!(sample.replica_id.is_none());
            assert_eq!(
                sample.replica_role,
                Some(NativeResourceReplicaRole::Mssql(MssqlResourceReplicaRole::from_native_code(role).unwrap()))
            );
            assert_eq!(sample.data_io_accounting, DataIoAccounting::ComputeLocalSsd);
            let cpu = sample
                .metrics
                .iter()
                .find(|metric| metric.key == "cpu" && metric.scope == MeasurementScope::Database)
                .unwrap();
            assert_eq!(cpu.value, Some(0.0));
            assert_eq!(cpu.limit_basis, ResourceLimitBasis::DatabaseLimit);
            export_roundtrip(&description, "readable-history-scripted", record);
        }
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 9);
        assert_eq!(trace.calls().iter().filter(|call| call.sql.contains("sys.dm_db_resource_stats")).count(), 3);
        assert!(
            !trace
                .calls()
                .iter()
                .any(|call| call.sql.contains("sys.resource_stats")
                    || call.sql.contains("sys.query_store_runtime_stats"))
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn non_hyperscale_readers_keep_current_member_unknown_and_never_turn_pid_or_role_into_replica_identity() {
    let mut data = replies(1);
    for index in [2, 4, 6, 7] {
        data[index].as_mut().unwrap()[0] = replace(&data[index].as_ref().unwrap()[0], &[("replica_id", Val::Null)]);
    }
    for row in data[5].as_mut().unwrap() {
        *row = replace(row, &[("database_edition", Val::Text("Business Critical".into())), ("replica_id", Val::Null)]);
    }
    let (mut source, _) = source(data, &request(), Some(1));
    let description = source.describe().await.unwrap();
    let SourceObservation::SampleHistory {
        scope: Some(EngineFact::Mssql(MssqlFact::MssqlReadableResources(history))),
        ..
    } = &description.observation
    else {
        panic!("expected readable resources scope")
    };
    assert!(history.limitations().contains(&MssqlReadableResourceLimitation::CurrentMemberUnknown));
    assert!(matches!(
        history.current_reader.partition,
        SourcePartition::InstanceLocal { member: None, epoch: Some(_) }
    ));
    let rows = page(source.as_mut()).await.unwrap();
    assert!(rows.iter().all(|row| matches!(
        row,
        TelemetryRecord::ResourceSample(ResourceSampleRecord::Portable(sample))
            if sample.replica_id.is_none() && sample.data_io_accounting == DataIoAccounting::DataFiles
    )));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    let _ = source.close().await;
}

#[tokio::test]
async fn empty_partial_and_missing_suffix_history_are_distinct_from_a_healthy_empty_or_completed_window() {
    let empty = replace(
        &inventory(1),
        &[
            ("available_from", Val::Null),
            ("available_until", Val::Null),
            ("selected_count", Val::Int(0)),
            ("retained_count", Val::Int(0)),
            ("selected_first", Val::Null),
            ("selected_last", Val::Null),
            ("replica_role", Val::Null),
        ],
    );
    let partial = replace(&inventory(1), &[("available_from", Val::Text("2020-01-01T06:00:15Z".into()))]);
    for (inventory, stop) in [(empty, CollectionStop::SourceNotReady), (partial, CollectionStop::RetentionGap)] {
        let mut data = replies(1);
        data[3] = Ok(vec![inventory]);
        let (mut source, _) = source(data, &request(), Some(1));
        let description = source.describe().await.unwrap();
        assert!(!description.observation.covers_request());
        assert!(!description.observation.can_advance_history_window());
        assert!(matches!(
            source.read_page(TelemetryStream::ResourceSamples, None).await.unwrap(),
            CollectionRead::Stopped(actual) if actual == stop
        ));
        assert_eq!(source.query_count(), 4);
        let _ = source.close().await;
    }
    let mut data = replies(1);
    data[5] = Ok(vec![]);
    let (mut source, _) = source(data, &request(), Some(1));
    source.describe().await.unwrap();
    assert!(page(source.as_mut()).await.unwrap().is_empty());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    let _ = source.close().await;
}
