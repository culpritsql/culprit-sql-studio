//! Reopen the original member's retained workload and reject the foreign compiling database.
use super::{Captured, OwnedCaptures};
use culprit_core::telemetry::NativeDataset;
use culprit_core::telemetry::*;
use culprit_mssql::{dataset::MssqlDataset, plan_cache::runtime::CachedStatementContext};
use culprit_mssql_provider::native_test_support::{
    ReplicaWorkload, receipt_directory, save_cost_receipt, with_replica_workload,
};
use culprit_read::cancellation::CollectionCancellation;
use serde_json::{Value, json};

fn native_context(record: &TelemetryRecord) -> &CachedStatementContext {
    match record {
        TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCachedRuntime(row),
                )),
            ..
        }) => &row.context,
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact:
                ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCachedDefinition(row),
                )),
            ..
        }) => &row.context,
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact:
                ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlRetainedPlan(row),
                )),
            ..
        }) => &row.context,
        _ => panic!("the selected original cache recipe must retain its declared native family"),
    }
}

fn assert_original_cache(
    capture: &Captured,
    activity: &Captured,
    expected: &[CachedStatementContext],
    foreign: &CachedStatementContext,
) -> Value {
    let source = capture.source().unwrap();
    assert!(source.partition.is_qualified());
    assert_eq!(source.partition, activity.source().unwrap().partition);
    assert_eq!(source.target, activity.source().unwrap().target);
    assert!(
        source.target.database().unwrap().incarnation.is_none(),
        "native local GUIDs never become a global database identity"
    );
    let snapshot = source.observation.snapshot().unwrap();
    assert!(matches!(
        snapshot.dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))
            | SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions))
            | SnapshotDataset::RetainedPlans
    ));
    assert!(!capture.records.is_empty());
    assert!(capture.records.iter().all(|row| native_context(&row.record).database_id == expected[0].database_id));
    assert!(
        !capture.records.iter().any(|row| native_context(&row.record) == foreign),
        "same SQL compiled in master must remain outside the selected original database"
    );
    let mut selected = Vec::new();
    for context in expected {
        let rows = capture.records.iter().filter(|row| native_context(&row.record) == context).collect::<Vec<_>>();
        let [row] = rows.as_slice() else { panic!("one exact original native statement incarnation per owned SELECT") };
        match &row.record {
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlCachedRuntime(runtime),
                    )),
                ..
            }) => {
                assert_eq!(runtime.executions.as_deref(), Some("1"));
                assert_eq!(runtime.reset, culprit_model::time::ResetMarker::Unknown);
                assert!(runtime.measured());
            }
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                fact:
                    ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlCachedDefinition(definition),
                    )),
                ..
            }) => {
                assert!(definition.statement.payload.is_available());
                assert!(
                    definition.estimated_plan.payload.is_available(),
                    "a genuine native estimated plan must be retained"
                );
            }
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                fact:
                    ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
                    )),
                ..
            }) => {
                assert!(definition.statement.payload.is_available());
                // Keep the native optional setting and payload as observed. A setting alone does not exclude
                // another native capture route, or make an absent retained body an actual measurement.
                assert!(definition.is_valid());
            }
            _ => unreachable!(),
        }
        selected.push(json!({"context":context,"record_id":row.record_id}));
    }
    json!({"source":source,"capture":capture.manifest.capture,"source_queries":capture.manifest.source_queries,
        "selected":selected,"native_work_settled":!capture.manifest.read_metrics.as_ref().unwrap().has_unconfirmed_work(),
        "status":capture.manifest.status,"production_cost_qualified":false})
}

#[tokio::test]
#[ignore = "requires the explicit nonce-owned readable CU27 AG wrapper; no production endpoints"]
async fn owned_readable_ag_workload_uses_real_factory_and_isolates_original_member_cache_populations() {
    with_replica_workload(|ReplicaWorkload { provider, role, actor, expected, foreign }| async move {
        let secondary = role == "secondary";
        let mut captures = OwnedCaptures::new(provider)?;
        let cancellation = CollectionCancellation::default();
        let activity = captures.capture(CollectionSelection::plain_activity(), &cancellation).await?;
        assert_recipe(&activity, true)?;
        let native = activity.source()?.observation.activity().unwrap();
        assert_eq!(native.database_writable, Some(!secondary));
        activity.with_activity_frame(|frame| {
            assert!(frame.is_qualified());
            assert!(frame.session_rows(&actor).any(|row| row.observation.idle && row.observation.open_transactions.is_some_and(|count| count > 0)));
            Ok(())
        })?;
        let mut receipts = Vec::new();
        for dataset in [
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
            SnapshotDataset::RetainedPlans,
        ] {
            let captured = captures.capture(CollectionSelection::plain_snapshot(dataset), &cancellation).await?;
            assert_recipe(&captured, dataset == SnapshotDataset::RetainedPlans)?;
            receipts.push(assert_original_cache(&captured, &activity, &expected, &foreign));
            captures.verify_retained(&captured).await?;
        }
        captures.verify_retained(&activity).await?;
        save_cost_receipt(&receipt_directory(), "readable-workload", &json!({
            "case":"readable-member-local-workload","expected_role":role,"native_activity_source":activity.source()?,
            "native_actor":actor,"source_recipes":receipts,"shared_query_store_read":false,
            "cache_walk_server_work_bound":"unknown; TOP and payload limits do not bound the server-wide search",
            "production_cost_qualified":false,"native_role_coverage":"this one observed member only",
        }))
    }).await.unwrap();
}

fn assert_recipe(capture: &Captured, builtin: bool) -> culprit_model::error::Result<()> {
    let recipe = crate::registry::registration(culprit_portable_roster::engine_ids::MSSQL)
        .unwrap()
        .telemetry_recipes()
        .to_vec()
        .into_iter()
        .find(|recipe| recipe.accepts(&capture.manifest.request))
        .expect("installed original recipe");
    match (builtin, recipe.admission) {
        (true, RecipeAdmission::BuiltinSafety(policy)) => {
            assert!(crate::registry::mssql::builtin_safety::verify(&policy)?);
        }
        (false, RecipeAdmission::Unqualified) => (),
        (_, actual) => panic!("unexpected admission for {}: {actual:?}", recipe.id),
    }
    Ok(())
}
