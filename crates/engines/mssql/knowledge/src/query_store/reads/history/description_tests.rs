use crate::database_identity::azure::AzureDatabase;
use crate::query_store::reads::history::settings;
use crate::row::{NativeRow, Val};
use crate::session::scripted::{FakeRead, refusal};
use culprit_model::ErrorCode;
use culprit_protocol::wait_semantics::WaitCaptureState;

fn options(state: &str) -> NativeRow {
    crate::row::replace(
        &crate::query_store::reads::history::fixture::options(5, true),
        &[("actual_state_desc", Val::Text(state.into()))],
    )
}

#[tokio::test]
async fn native_capture_mode_is_qualified_independently_from_historical_readability() {
    for (state, capture) in [("READ_CAPTURE_SECONDARY", true), ("READ_WRITE", true), ("READ_ONLY", false)] {
        let mut reader = FakeRead::new(vec![Ok(vec![options(state)])]);
        let settings = settings(&mut reader).await.unwrap();
        assert_eq!(settings.actual_state, state);
        assert_eq!(settings.layout.mode.accepts_local_capture(), capture);
        assert_eq!(settings.wait_capture, WaitCaptureState::Enabled);
        assert_eq!(reader.calls.len(), 1);
    }
}

#[tokio::test]
async fn unknown_native_mode_is_unavailable_without_followup_or_configuration_changes() {
    let mut reader = FakeRead::new(vec![Ok(vec![options("FUTURE_MODE")])]);
    let error = settings(&mut reader).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Unsupported);
    assert_eq!(reader.calls.len(), 1);
    assert!(!reader.calls[0].sql.contains("ALTER"));
}

/// Query Store has the same rows on every copy. What a server counts itself is another matter.
#[tokio::test]
async fn the_history_of_a_readable_copy_is_the_databases_and_a_current_read_asks_which_copy_it_is() {
    let row = NativeRow::of(&[
        ("database_name", Val::Text("fixture".into())),
        ("incarnation", Val::Text("logical".into())),
        ("physical_incarnation", Val::Text("physical".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
    ]);
    let mut history = FakeRead::new(vec![Ok(vec![row.clone()])]);
    let (database, physical) = crate::database_identity::read_azure(&mut history)
        .await
        .unwrap()
        .history_identity("fixture.invalid", 1433)
        .unwrap();
    assert_eq!(database.incarnation.as_deref(), Some("logical"));
    assert_eq!(physical, "physical");
    assert_eq!(history.calls.len(), 1);

    let refused = refusal(ErrorCode::PermissionDenied, 300);
    let mut operational = FakeRead::new(vec![Ok(vec![row]), Err(refused)]);
    let error = AzureDatabase::read(&mut operational, "fixture.invalid", 1433).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(operational.calls.len(), 2);
    assert_eq!(history.calls[0].sql, operational.calls[0].sql, "one native identity projection/decoder");
    assert!(operational.calls[1].sql.contains("'ReplicaID'"), "{}", operational.calls[1].sql);
}
