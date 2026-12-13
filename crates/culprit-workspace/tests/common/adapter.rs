//! Warehouse adapter conformance inputs and assertions.
use culprit_core::telemetry::*;
use culprit_workspace::capture_fixtures::{
    Recovery, activity::activity_evidence_cases, activity_sample, assert_operational_capture, fixture,
};

pub(crate) fn assert_page_wait_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    assert_operational_capture(capture, source, records);
    assert_eq!(source.observation.snapshot().unwrap().dataset, SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets));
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
        SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions)
    );
}

pub(crate) fn activity_with_wait_resource(
    destination: &str,
    schema: &str,
    sequence: u64,
    kind: culprit_core::WaitResourceKind,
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
                culprit_core::WaitResourceKind::MemoryPage => "PAGELATCH_EX",
                culprit_core::WaitResourceKind::PageIo => "PAGEIOLATCH_SH",
                culprit_core::WaitResourceKind::DataLock => "native-data-lock",
            }
            .into(),
        ),
        elapsed_ms: Some("40000".into()),
        owners: vec![],
        resources: None,
        identified_resources: vec![culprit_core::ObservedWaitResource {
            kind,
            native: NativeIdentity::new("native-wait-resource").qualified("namespace", "native-local"),
        }],
    });
    Recovery::capture(destination, schema, source, vec![TelemetryRecord::from(row)], sequence)
}

pub(crate) fn waits(destination: &str, schema: &str, sequence: u64, empty: bool, complete: bool) -> Recovery {
    let (mut manifest, _) = fixture();
    manifest.source.source = "wait-counters".into();
    manifest.source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Mssql(MssqlDataset::WaitCounters),
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: u32::from(!empty),
        sources: vec![StateSourceCoverage::observed("native-waits".into(), u32::from(!empty), complete)],
    });
    let row = TelemetryRecord::WaitCounter(WaitCounterObservation {
        mechanism: None,
        source: "native-waits".into(),
        wait_type: "LCK_M_X".into(),
        scope: culprit_model::MeasurementScope::Database,
        reset: culprit_model::ResetMarker::Unknown,
        waiting_tasks_count: "9007199254740993".into(),
        wait_time_ms: "9223372036854775807".into(),
        signal_wait_time_ms: "0".into(),
        max_wait_time_ms: "7".into(),
    });
    Recovery::capture(destination, schema, manifest.source, if empty { vec![] } else { vec![row] }, sequence)
}
