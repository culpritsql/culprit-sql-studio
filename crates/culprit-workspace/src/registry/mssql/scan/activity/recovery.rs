use culprit_core::{
    facts::mssql::bind_recovery_point,
    telemetry::{
        ActivityPopulation, ActivityRequestFocus, ActivitySnapshotDescription, CaptureIdentity, CaptureRevision,
        CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, SourceContinuity, SourceObservation,
        StateSourceCoverage, TelemetryRecord, digest,
    },
};
use culprit_mssql_provider::native_test_support::activity_inspection;
use culprit_protocol::request_work::NativeRequestOrigin;

fn request_focus(origin: &NativeRequestOrigin) -> ActivityRequestFocus {
    let origin = origin.as_origin();
    let roster = culprit_portable_roster::builtin_roster();
    let (source, _) = culprit_core::evidence::test_support::mssql_current_work_evidence(
        culprit_core::evidence::test_support::MssqlWorkCase::Observed,
    );
    let (_, _, result) = source.observation.current_request_work_result().unwrap();
    let mut focus = *result.focus.clone().unwrap();
    focus.database_writable = origin.database_writable;
    focus.target = origin.target.clone();
    focus.partition = origin.partition.clone();
    focus.epoch = origin.partition.native_epoch().unwrap().into();
    focus.original.key = origin.actor.clone();
    focus.source = culprit_core::source_id::SESSIONS.into();
    focus.original.database = origin.target.database().map(|database| database.database.clone());
    focus.original_observed_at = origin.observed_at.into();
    focus.statement_identity = origin.statement_identity.clone();
    focus.original.statement_identity = Some(origin.statement_identity.clone());
    let parent = CollectionDescription {
        target: focus.target.clone(),
        partition: focus.partition.clone(),
        source: focus.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            at: focus.original_observed_at.clone(),
            observed_from: focus.original_observed_at.clone(),
            observed_until: focus.original_observed_at.clone(),
            epoch: Some(focus.epoch.clone()),
            database_writable: focus.database_writable,
            scope: culprit_core::MeasurementScope::Database,
            population: ActivityPopulation::DefaultDatabaseConnections,
            native_rows: 1,
            observations: 1,
            coverage: StateSourceCoverage::collected(focus.source.clone(), 1),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "controlled-native-recovery-reader".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-native-recovery-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let row = ExportedRecord::new_in(
        &parent,
        &capture,
        TelemetryRecord::Activity(Box::new(focus.original.clone())),
        roster.require(&parent.target.engine()).unwrap(),
    )
    .unwrap();
    focus.parent =
        DiagnosticEvidenceRef::from_export(&parent, &digest(b"controlled-native-recovery-manifest"), &row, 0).unwrap();
    focus
}

#[tokio::test]
async fn bound_recovery_point_exposes_native_blocking_readers_and_rejects_defects() {
    let (read, origin) = activity_inspection::readable_secondary_recovery_read(None).await.unwrap();
    let focus = request_focus(&origin);
    let point = bind_recovery_point(read, &focus).unwrap();
    assert!(point.context.target.database().unwrap().incarnation.is_none());
    assert_eq!(point.native_blocking_readers().len(), 1);
    assert_eq!(point.native_blocking_readers()[0].session, point.focus.original.key.session);

    for defect in ["reader-reuse", "redo-reuse", "different-wait", "ag-member", "final-role"] {
        let result = activity_inspection::readable_secondary_recovery_read(Some(defect)).await;
        match defect {
            "final-role" => assert!(result.is_err(), "{defect}"),
            "ag-member" => {
                let (read, origin) = result.unwrap();
                assert!(bind_recovery_point(read, &request_focus(&origin)).is_err(), "{defect}");
            }
            _ => {
                let (read, origin) = result.unwrap();
                let point = bind_recovery_point(read, &request_focus(&origin)).unwrap();
                assert!(point.native_blocking_readers().is_empty(), "{defect}");
            }
        }
    }
}
