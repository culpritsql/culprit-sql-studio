//! Compare the raw nonce-owned allocation with the same live task read through the installed registry.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::*;
use culprit_model::{identity::SharedResourceKind, plan::DefinitionPayload};
use culprit_mssql::request_work::task_space::TaskRequestContext;
use culprit_mssql_provider::native_test_support::with_task_space_fixture;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

#[tokio::test]
#[ignore = "requires an owned nonce-labelled loopback SQL Server and the smoke-provider environment"]
async fn native_task_allocations_keep_checked_current_context_without_allocator_or_session_total_inference() {
    with_task_space_fixture(async |native, original, work, native_queries| {
        let metrics = culprit_core::telemetry::ReadWorkMetrics::from(work);
        assert!(metrics.is_valid());
        assert!(metrics.templates.iter().all(|row| row.timeouts == 0 && row.unconfirmed_cancellations == 0));
        eprintln!("owned task metadata acquisition: {}", serde_json::to_string(&metrics).unwrap());
        let provider = MssqlBinding(native);
    let recipe = super::super::recipes::declarations().into_iter().find(|recipe| recipe.id == "mssql.task-space").unwrap();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace))),
        budget: recipe.budget.intersection(&CollectionBudget::default()),
    };
    assert_eq!(request.budget.max_queries, native_queries + 1);
    let mut source = provider.telemetry_source(culprit_core::TelemetryRequest::Ordinary(&request)).unwrap();
    let created_queries = source.query_count();
    let captured = async {
        let description = source.describe().await?;
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            match source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await? {
                CollectionRead::Page { records, next_cursor } => {
                    rows.extend(records);
                    cursor = next_cursor;
                    if cursor.is_none() {
                        break;
                    }
                }
                CollectionRead::Stopped(stop) => return Err(stop.error()),
            }
        }
        let completed = source.finish().await?;
        Ok::<_, culprit_model::error::Error>((description, rows, completed))
    }
    .await;
    let queries = source.query_count();
    let shutdown = source.close().await;
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert_eq!(provider.0.source_shutdown(), SourceShutdown::Quiescent);
    assert_eq!(created_queries, 0, "the real factory must not connect before collection");
    let (description, rows, completed) = captured.unwrap();
    assert_eq!(completed, SourceCompletion::Verified);
    assert!(
        matches!(&description.partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } if member.kind==SharedResourceKind::Instance)
    );
    assert!(
        description.target.database().unwrap().incarnation.is_none(),
        "local recovery metadata is not global database authority"
    );
    assert_eq!(queries, native_queries);
    let observed = rows
        .iter()
        .find_map(|record| match record {
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::TaskSpace(task),
                    )),
                ..
            }) if task.task.session_id == original.task.session_id && task.task.execution_context_id == "0" => Some(task.as_ref()),
            _ => None,
        })
        .expect("the real factory must retain the owned native task");
    assert_eq!(observed.task, original.task);
    assert_eq!(observed.user_allocated_pages, original.user_allocated_pages);
    assert_eq!(observed.user_deallocated_pages, original.user_deallocated_pages);
    assert_eq!(observed.internal_allocated_pages, original.internal_allocated_pages);
    assert_eq!(observed.internal_deallocated_pages, original.internal_deallocated_pages);
    assert_eq!(observed.request_context(), TaskRequestContext::CheckedAtBounds);
    assert!(
        matches!(&observed.request.as_ref().unwrap().statement, DefinitionPayload::Available { text, .. } if text.contains("WAITFOR") && !text.contains("INSERT"))
    );
    assert_eq!(recipe.version, 6);
    assert!(matches!(recipe.admission, RecipeAdmission::BuiltinSafety(_)));
    }).await;
}

#[tokio::test]
#[ignore = "requires an owned nonce-labelled loopback SQL Server and CULPRIT_NATIVE_COST_RECEIPT_DIR"]
async fn owned_task_space_cost_matrix_preserves_native_work_and_settlement() {
    use culprit_mssql_provider::native_test_support::{
        MeasurementReceipt, TaskSpaceReceipts, run_task_space_cost_matrix,
    };
    let recipe =
        super::super::recipes::declarations().into_iter().find(|recipe| recipe.id == "mssql.task-space").unwrap();
    run_task_space_cost_matrix(TaskSpaceReceipts {
        recipe: serde_json::json!(recipe),
        read_work: |work| {
            let bound = culprit_core::telemetry::ReadWorkMetrics::from(work);
            MeasurementReceipt { valid: bound.is_valid(), metrics: serde_json::json!(bound) }
        },
        snapshot: |snapshot| serde_json::json!(culprit_core::facts::mssql::bind_task_space_snapshot(snapshot)),
    })
    .await;
}
