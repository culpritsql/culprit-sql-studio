//! Warehouse adapter conformance inputs and assertions.

use culprit_core::telemetry::NativeDataset;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;

use culprit_mssql::request_work::page_waits::PageTargetScope;

use culprit_mssql_portable::capture::MssqlDataset;

use crate::capture_fixtures::{
    Recovery, activity::activity_evidence_cases, activity_sample, assert_operational_capture,
};
use culprit_core::telemetry::*;
use culprit_model::{coverage::StateSourceCoverage, identity::NativeIdentity, valid_digest};
use culprit_protocol::CollectionTarget;

pub(crate) fn assert_page_wait_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, records);
    assert_eq!(
        source.observation.snapshot().unwrap().dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))
    );
    for record in records {
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::PageWait(page),
                )),
            ..
        }) = record
        else {
            panic!()
        };
        assert!(culprit_core::telemetry::page_wait_fits_source(page, source));
        if let Some(target) = &page.target
            && let PageTargetScope::SharedResource { context } = &target.scope
        {
            assert_eq!(context.target, source.target);
            assert_eq!(context.partition, source.partition);
            assert_eq!(page.request.database.as_deref(), Some("db"));
            assert_eq!(target.header.database_id, 2);
        }
    }
}

pub(crate) fn assert_page_wait_scope_projection(details: &serde_json::Value, source: &CollectionDescription) {
    if matches!(source.target, CollectionTarget::Shared(_)) {
        let context = details.pointer("/target/scope/context").expect("shared context reference");
        assert_eq!(context["target"], serde_json::json!({"key":source.target.telemetry_id().unwrap()}));
        assert!(context["partition"]["key"].as_str().is_some_and(valid_digest));
        let public = serde_json::to_string(details).unwrap();
        assert!(!public.contains("private-tempdb-machine-canary"));
        assert!(!public.contains("private-tempdb-instance-canary"));
    }
}

pub(crate) fn assert_runtime_distribution_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, records);
    assert!(source.target.database().is_some());
    assert_eq!(
        source.observation.snapshot().unwrap().dataset,
        SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::RuntimeDistributions))
    );
}

pub(crate) fn activity_with_wait_resource(
    destination: &str,
    schema: &str,
    sequence: u64,
    kind: culprit_model::wait_resources::WaitResourceKind,
) -> Recovery {
    let (mut source, _) = activity_evidence_cases().remove(0);
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.native_rows = 1;
    snapshot.observations = 1;
    snapshot.coverage = StateSourceCoverage::collected(source.source.clone(), 1);
    let mut row = activity_sample();
    row.state = "waiting".into();
    row.wait = Some(ActivityWait {
        class: None,
        native_type: Some(
            match kind {
                culprit_model::wait_resources::WaitResourceKind::MemoryPage => "PAGELATCH_EX",
                culprit_model::wait_resources::WaitResourceKind::PageIo => "PAGEIOLATCH_SH",
                culprit_model::wait_resources::WaitResourceKind::DataLock => "native-data-lock",
            }
            .into(),
        ),
        elapsed_ms: Some(culprit_model::Counter::new(40_000)),
        owners: vec![],
        resources: None,
        identified_resources: vec![culprit_model::wait_resources::ObservedWaitResource {
            kind,
            native: NativeIdentity::new("native-wait-resource").qualified("namespace", "native-local"),
        }],
    });
    Recovery::capture(destination, schema, source, vec![TelemetryRecord::from(row)], sequence)
}
