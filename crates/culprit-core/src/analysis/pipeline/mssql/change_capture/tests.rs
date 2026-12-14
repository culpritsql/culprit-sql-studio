use crate::SnapshotDraft as Snapshot;
use crate::analysis::pipeline::operational_reports;
use crate::telemetry::RecordedOperationalRead;
use culprit_model::coverage::SourceState;
fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json"))).unwrap()
}
#[test]
fn absent_originals_do_not_create_history_or_healthy_zero() {
    let mut snapshot = snapshot();
    let access = crate::analysis::test_engine_access(&snapshot);
    let reports = operational_reports::explain(&mut snapshot, access).unwrap();
    assert!(reports.cdc().is_none());
    assert!(reports.change_feed().is_none());
}
#[test]
fn explicit_withdrawals_preserve_each_raw_family_without_fabricated_native_context() {
    let mut snapshot = snapshot();
    let original = RecordedOperationalRead::Unavailable {
        reason: culprit_model::message!("view.change_capture.history.sharing_withheld"),
    };
    crate::facts::mssql::set_change_capture(
        &mut snapshot,
        serde_json::from_value(serde_json::json!({"cdc":[original.clone()],"change_feed":[original.clone()]})).unwrap(),
    )
    .unwrap();
    let access = crate::analysis::test_engine_access(&snapshot);
    let reports = operational_reports::explain(&mut snapshot, access).unwrap();
    let cdc = reports.cdc().unwrap();
    let feed = reports.change_feed().unwrap();
    for (state, complete, context, entries) in [
        (cdc[0].source_state, cdc[0].read_complete, cdc[0].context.as_ref(), cdc[0].entries.len()),
        (feed[0].source_state, feed[0].read_complete, feed[0].context.as_ref(), feed[0].entries.len()),
    ] {
        assert_eq!(state, SourceState::Unavailable);
        assert!(!complete);
        assert!(context.is_none());
        assert_eq!(entries, 0);
    }
    assert_eq!(
        crate::facts::mssql::change_capture_originals(
            &snapshot,
            culprit_mssql_portable::capture::MssqlChangeCaptureFamily::Cdc
        ),
        std::slice::from_ref(&original)
    );
    assert_eq!(
        crate::facts::mssql::change_capture_originals(
            &snapshot,
            culprit_mssql_portable::capture::MssqlChangeCaptureFamily::ChangeFeed
        ),
        &[original]
    );
}

#[test]
fn a_foreign_snapshot_does_not_publish_withdrawn_sql_server_change_history() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/sqlite-demo.json")))
            .unwrap();
    let original = RecordedOperationalRead::Unavailable {
        reason: culprit_model::message!("view.change_capture.history.sharing_withheld"),
    };
    let saved = snapshot.observations.clone();
    assert!(
        crate::facts::mssql::set_change_capture(
            &mut snapshot,
            serde_json::from_value(serde_json::json!({"cdc":[original.clone()],"change_feed":[original]})).unwrap(),
        )
        .is_err()
    );
    assert_eq!(snapshot.observations, saved);
    let access = crate::analysis::test_engine_access(&snapshot);
    let reports = operational_reports::explain(&mut snapshot, access).unwrap();
    assert!(reports.cdc().is_none());
    assert!(reports.change_feed().is_none());
}
