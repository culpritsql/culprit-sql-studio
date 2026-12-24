use super::MssqlChangeCaptureFamily;

type RecordedChangeCaptureHistories = super::RecordedChangeCaptureHistories<()>;
type RecordedOperationalRead = culprit_protocol::capture_history::RecordedRead<()>;

#[test]
fn required_family_rosters_survive_roundtrip_without_legacy_keys_or_synthetic_availability() {
    let empty = RecordedChangeCaptureHistories::default();
    assert_eq!(serde_json::to_value(&empty).unwrap(), serde_json::json!({"cdc":[],"change_feed":[]}));
    for invalid in [
        serde_json::json!({}),
        serde_json::json!({"cdc":[]}),
        serde_json::json!({"cdc":null,"change_feed":[]}),
        serde_json::json!({"cdc":[],"change_feed":[],"healthy":true}),
    ] {
        assert!(serde_json::from_value::<RecordedChangeCaptureHistories>(invalid).is_err());
    }
    let original =
        RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.change_capture.history.invalid") };
    let histories: RecordedChangeCaptureHistories =
        serde_json::from_value(serde_json::json!({"cdc":[original],"change_feed":[]})).unwrap();
    let bytes = serde_json::to_vec(&histories).unwrap();
    let restored: RecordedChangeCaptureHistories = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(restored.originals(MssqlChangeCaptureFamily::Cdc), histories.originals(MssqlChangeCaptureFamily::Cdc));
    assert!(restored.originals(MssqlChangeCaptureFamily::ChangeFeed).is_empty());
}
