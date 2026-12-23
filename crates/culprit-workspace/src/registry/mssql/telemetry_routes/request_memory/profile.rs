use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::SharedResourceKind;
use culprit_model::{error::ErrorCode, error_detail::CollectionStop};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        ))),
        budget: CollectionBudget { page_rows: 1, max_snapshot_rows: 64, ..Default::default() },
    }
}

fn azure_replies(native: NativeRow, final_context: NativeRow) -> Replies {
    vec![
        Ok(vec![azure_platform()]),
        Ok(vec![database_context(5)]),
        Ok(grant_columns()),
        Ok(vec![native]),
        Ok(vec![statement_details(42, "SELECT * FROM dbo.orders WHERE id=42")]),
        Ok(vec![final_context]),
    ]
}

async fn grant(source: &mut TelemetrySource, description: &CollectionDescription) -> ExecutionGrantObservation {
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!("expected operational page")
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    let exported = export_roundtrip(description, "memory-native-profile", records.into_iter().next().unwrap());
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))),
        ..
    }) = exported.record
    else {
        panic!("expected execution grant")
    };
    *grant
}

#[tokio::test]
async fn factory_options_admit_boxed_memory_with_its_original_local_owner_role_and_nine_query_bound() {
    for writable in ["READ_WRITE", "READ_ONLY"] {
        let owner = replace(&database_context(3), &[("updateability", Val::Text(writable.into()))]);
        let native = replace(
            &grant_row(),
            &[("edition", Val::Int(3)), ("major", Val::Int(16)), ("updateability", Val::Text(writable.into()))],
        );
        let (mut source, _) = source(
            vec![
                Ok(vec![instance_metadata()]),
                Ok(vec![instance_epoch(100)]),
                Ok(vec![owner.clone()]),
                Ok(grant_columns()),
                Ok(vec![native]),
                Ok(vec![statement_details(42, "SELECT * FROM dbo.orders WHERE id=42")]),
                Ok(vec![instance_metadata()]),
                Ok(vec![instance_epoch(100)]),
                Ok(vec![owner]),
            ],
            &request(),
            None,
        );
        let description = source.describe().await.unwrap();
        assert!(description.target.database().unwrap().incarnation.is_none());
        let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } = &description.partition else {
            panic!("expected qualified instance-local partition")
        };
        assert_eq!(member.kind, SharedResourceKind::Instance);
        assert!(description.partition.is_qualified());
        assert_eq!(source.query_count(), 6);
        let grant = grant(source.as_mut(), &description).await;
        assert_eq!(grant.requested_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
        assert!(grant.request.as_ref().unwrap().statement.is_available());
        assert!(grant.workload_group_tempdb.is_none());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 9);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn factory_options_preserve_azure_logical_and_physical_identity_after_endpoint_discovery() {
    let (mut source, _) = source(azure_replies(grant_row(), database_context(5)), &request(), None);
    let description = source.describe().await.unwrap();
    assert_eq!(description.target.database().unwrap().incarnation.as_deref(), Some("logical-guid"));
    let SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } = &description.partition else {
        panic!("expected qualified instance-local partition")
    };
    assert_eq!(member.kind, SharedResourceKind::Node);
    assert_eq!(member.namespace.id, "logical-guid");
    assert_eq!(member.native.id, "91487244-730d-4b83-8e49-d482241c7288");
    assert!(description.partition.is_qualified());
    assert_eq!(source.query_count(), 5);
    let grant = grant(source.as_mut(), &description).await;
    assert!(grant.workload_group_tempdb.is_none());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn endpoint_discovery_does_not_bypass_azure_primary_or_known_platform_admission() {
    for role in [Val::Text("READ_ONLY".into()), Val::Null] {
        let (mut source, _) = source(
            vec![Ok(vec![azure_platform()]), Ok(vec![replace(&database_context(5), &[("updateability", role)])])],
            &request(),
            None,
        );
        assert_eq!(source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
        assert_eq!(source.query_count(), 2, "no column inventory or grant read follows an unknown/secondary role");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let (mut unknown, _) =
        source(vec![Ok(vec![replace(&instance_metadata(), &[("edition", Val::Int(0))])])], &request(), None);
    assert_eq!(unknown.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(unknown.query_count(), 1);
    assert_eq!(unknown.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_azure_logical_physical_or_role_identity_refuses_the_original_frame_before_sql_enrichment() {
    for (field, changed) in [
        ("incarnation", "another-logical-database"),
        ("physical_incarnation", "another-physical-database"),
        ("updateability", "READ_ONLY"),
    ] {
        let (mut source, _) = source(
            azure_replies(replace(&grant_row(), &[(field, Val::Text(changed.into()))]), database_context(5)),
            &request(),
            None,
        );
        let error = source.describe().await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged, "{field}");
        assert_eq!(source.query_count(), 4, "{field}: no replacement read or SQL enrichment");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn changed_final_azure_logical_or_physical_owner_cannot_verify_the_frozen_capture() {
    for field in ["incarnation", "physical_incarnation"] {
        let (mut source, _) = source(
            azure_replies(grant_row(), replace(&database_context(5), &[(field, Val::Text("another-owner".into()))])),
            &request(),
            None,
        );
        let description = source.describe().await.unwrap();
        grant(source.as_mut(), &description).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed, "{field}");
        assert_eq!(source.query_count(), 6);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
