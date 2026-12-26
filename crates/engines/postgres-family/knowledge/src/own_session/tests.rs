use super::*;
use culprit_model::{ActivityKey, NativeActivityIdentity};
use culprit_protocol::activity::ActivityCounters;

fn backend(kind: &str, oid: Option<&str>) -> BackendSample {
    BackendSample {
        database_oid: oid.map(str::to_owned),
        database_name: Some("orders".into()),
        backend_type: Some(kind.into()),
        ..BackendSample::default()
    }
}

/// A worker works in a database too, but no client waits behind it.
#[test]
fn only_a_client_in_a_known_database_is_grouped() {
    let session = NativeActivityIdentity { id: "42".into(), generation: "2026-10-01T10:00:00Z".into() };
    let key = ActivityKey { session, request: None, transaction: None };
    let row = SessionRow {
        key: &key,
        command: None,
        client: None,
        counters: &ActivityCounters::default(),
        last_request_end_age_ms: None,
    };
    let native = backend("client backend", Some("16384"));
    let client = native.client(&row).unwrap();
    assert_eq!((client.database.native_id(), client.database.name()), (Some("16384"), Some("orders")));
    assert!(client.times == SessionTimes::BackendUtc { started: "2026-10-01T10:00:00Z" });
    for other in [
        backend("client backend", None),
        backend("client backend", Some("0")),
        backend("autovacuum worker", Some("16384")),
    ] {
        assert!(other.client(&row).is_none(), "{other:?}");
        assert_eq!(other.databases().session_name, Some("orders"), "the session still names it");
    }
}
