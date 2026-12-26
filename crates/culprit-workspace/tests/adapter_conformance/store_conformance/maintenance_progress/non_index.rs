use super::*;
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use culprit_postgres_knowledge::{
    family::maintenance_command::MaintenanceCommand, maintenance_progress::PostgresMaintenanceWork,
};
use culprit_protocol::TelemetryStream;
use std::collections::BTreeSet;

fn non_index_cases() -> impl Iterator<Item = (CollectionDescription, Vec<TelemetryRecord>)> {
    crate::capture_fixtures::maintenance_progress::maintenance_progress_evidence_cases().into_iter().filter(
        |(_, rows)| {
            rows.iter().any(|row| {
                matches!(
                    row,
                    TelemetryRecord::Operational(culprit_core::Observation {
                        body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(point),
                        )),
                        ..
                    }) if matches!(
                        point.work,
                        PostgresMaintenanceWork::Vacuum { .. }
                            | PostgresMaintenanceWork::Analyze { .. }
                            | PostgresMaintenanceWork::Cluster { .. }
                    )
                )
            })
        },
    )
}

pub async fn non_index_command_work_counter_and_original_request_tampering_fail_the_native_receipt<
    H: StoreEvidenceHarness,
>() {
    let mut seen = BTreeSet::new();
    for (source, records) in non_index_cases() {
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(point),
                )),
            ..
        }) = &records[0]
        else {
            panic!()
        };
        if !seen.insert(point.command.as_native()) {
            continue;
        }
        let counter = match point.work {
            PostgresMaintenanceWork::Vacuum { .. } => "/work/progress/heap_blks_scanned",
            PostgresMaintenanceWork::Analyze { .. } => "/work/progress/sample_blks_scanned",
            PostgresMaintenanceWork::Cluster { .. } => "/work/progress/heap_tuples_written",
            _ => unreachable!(),
        };
        let replacement = if point.command == MaintenanceCommand::Analyze { "vacuum" } else { "analyze" };
        let fixture = Fixture::new::<H>(source, records).await;
        let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
        let column = schema.columns().iter().position(|column| column.name == "Details").unwrap();
        for (pointer, value) in [
            ("/command", json!(replacement)),
            ("/work/kind", json!("index-build")),
            ("/actor/request/generation", json!("2020-01-01T11:59:58Z")),
            ("/statement/id", json!("another-native-statement")),
            ("/database_oid", json!("16385")),
            (counter, json!("1")),
        ] {
            let mut rows = fixture.rows.clone();
            let mut details: Value = serde_json::from_str(rows[0][column].as_str().unwrap()).unwrap();
            *details.pointer_mut(pointer).unwrap() = value;
            rows[0][column] = json!(serde_json::to_string(&details).unwrap());
            fixture.replies(vec![rows]);
            let error = fixture
                .reader()
                .read_capture(
                    &fixture.range,
                    FAMILY,
                    EvidenceReadBudget {
                        recovery_payloads: Some(RecoveryPayloadBudget::default()),
                        ..Default::default()
                    },
                    Some(fixture.recovery.as_ref()),
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.detail,
                Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
                "{pointer}"
            );
            assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
        }
    }
    assert_eq!(seen.len(), 4);
}

pub async fn non_index_public_header_cannot_replace_original_count_focus_role_or_membership<H: StoreEvidenceHarness>() {
    for (pointer, value) in [
        ("/observation/data/snapshot/records", json!(0)),
        ("/observation/data/focus_key", json!(digest(b"another-original-maintenance-request"))),
        ("/observation/data/database_writable", json!(false)),
        ("/observation/data/membership", json!("not-observed")),
        ("/observation/data/binding", json!("unverified-original-scope")),
    ] {
        let (source, records) = non_index_cases().next().unwrap();
        let mut fixture = Fixture::new::<H>(source, records).await;
        let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
        let column = fixture
            .catalog
            .publication()
            .columns()
            .iter()
            .position(|column| column.name == "SourceDescription")
            .unwrap();
        let mut description: Value = serde_json::from_str(fixture.publication[column].as_str().unwrap()).unwrap();
        *description.pointer_mut(pointer).unwrap() = value;
        fixture.publication[column] = json!(serde_json::to_string(&description).unwrap());
        fixture.replies(vec![fixture.rows.clone()]);
        let error = fixture
            .reader()
            .read_capture(&fixture.range, FAMILY, EvidenceReadBudget::default(), None)
            .await
            .unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)), "{pointer}");
        assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
    }
}
