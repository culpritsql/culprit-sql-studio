use super::*;
use culprit_clickhouse_knowledge::reads::{DeclaredRead, IDENTITY_SQL, Parameters, Reach};
use culprit_protocol::{CollectionStop, SourceShutdown};
use std::sync::Mutex;

#[derive(Default)]
struct HeldSession {
    requests: Mutex<Vec<(&'static str, Parameters)>>,
    cancel_identity: bool,
}

impl Session for HeldSession {
    fn endpoint_labels(&self) -> &str {
        "fixture"
    }
    fn profiled(&self) -> bool {
        false
    }
    fn remember_version(&self, version: &str) {
        assert_eq!(version, "24.8.1");
    }
    fn shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    async fn query(&self, statement: &'static str, parameters: Parameters, _: Reach) -> Result<Vec<u8>> {
        self.requests.lock().unwrap().push((statement, parameters));
        if statement == IDENTITY_SQL {
            if self.cancel_identity {
                return Err(CollectionStop::Cancelled.error());
            }
            let owner = Identity {
                node: "node".into(),
                database: "shop".into(),
                database_uuid: "database-incarnation".into(),
                server_uuid: "server-incarnation".into(),
                server_run: None,
                uptime_s: 500,
                version: "24.8.1".into(),
                observed_at: "2026-01-02 03:04:00.000000".into(),
                timezone: "UTC".into(),
            };
            return Ok(serde_json::to_vec(&serde_json::json!({"data": [owner]})).unwrap());
        }
        assert_eq!(statement, LiveProcesses::READ.statements[0]);
        Ok(br#"{"data":[]}"#.to_vec())
    }
}

#[tokio::test]
async fn live_process_preview_follows_identity_on_the_held_session() {
    let session = HeldSession::default();
    let result = live(&session).await.unwrap();
    assert_eq!(result.taken_at, "2026-01-02T03:04:00.000000Z");
    assert!(result.processes.is_empty());
    let requests = session.requests.into_inner().unwrap();
    let [(identity, _), (processes, parameters)] = requests.as_slice() else {
        panic!("expected identity and process requests");
    };
    assert_eq!(*identity, IDENTITY_SQL);
    assert_eq!(*processes, LiveProcesses::READ.statements[0]);
    assert!(parameters.iter().any(|(key, value)| *key == "text_bytes" && value == "4096"));
}

#[tokio::test]
async fn a_cancelled_live_identity_cannot_start_a_process_request() {
    let session = HeldSession { cancel_identity: true, ..Default::default() };
    let error = live(&session).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(session.requests.into_inner().unwrap(), [(IDENTITY_SQL, vec![])]);
}
