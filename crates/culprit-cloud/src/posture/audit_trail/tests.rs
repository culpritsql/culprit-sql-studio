use super::*;
use crate::{CloudHttp, CloudPosture, JsonReply, PostureProvider, test_support};
use async_trait::async_trait;
use culprit_model::Secret;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const SERVER: &str = "/subscriptions/one/resourceGroups/shop/providers/Microsoft.Sql/servers/orders";

struct SignedIn;

#[async_trait]
impl culprit_auth::CommandRunner for SignedIn {
    async fn output(&self, _: &[&str], _: &[(&str, &str)]) -> Result<std::process::Output> {
        let server = json!({"id": SERVER, "public_network": "Enabled", "min_tls": "1.2"});
        let stdout = json!({"data": [server], "resultTruncated": "false"}).to_string().into_bytes();
        Ok(std::process::Output { status: Default::default(), stdout, stderr: Vec::new() })
    }
}

#[async_trait]
impl culprit_auth::BearerTokenProvider for SignedIn {
    async fn bearer_token(&self, _: &str) -> Result<Secret> {
        Ok("fixture".into())
    }
}

/// What Azure answers for the server and for the database. Without an answer, it keeps the caller waiting.
struct Settings {
    server: Option<(u16, Value)>,
    database: Option<(u16, Value)>,
    asked: Mutex<Vec<String>>,
}

#[async_trait]
impl CloudHttp for Settings {
    async fn get_bearer(&self, url: &str, _: &Secret, _: u64) -> Result<JsonReply> {
        let path = url.strip_prefix(&format!("https://management.azure.com{SERVER}/")).unwrap();
        self.asked.lock().unwrap().push(path.into());
        let answer = if path.starts_with("databases/") { &self.database } else { &self.server };
        match answer {
            Some((status, json)) => Ok(JsonReply { status: *status, json: json.clone() }),
            None => std::future::pending().await,
        }
    }
}

fn auditing(state: &str) -> Option<(u16, Value)> {
    Some((200, json!({"properties": {"state": state, "retentionDays": 0}})))
}

async fn posture_of(
    name: &str,
    server: Option<(u16, Value)>,
    database: Option<(u16, Value)>,
) -> (CloudPosture, Vec<String>) {
    let settings = Arc::new(Settings { server, database, asked: Mutex::default() });
    let azure = AzureCloud::new(Arc::new(SignedIn), Arc::new(SignedIn), settings.clone());
    let engine = culprit_portable_roster::engine_ids::MSSQL;
    let connection = test_support::connection("orders", engine, "orders.database.windows.net", Some(name));
    let posture = azure.read_posture(&connection).await.unwrap();
    assert_eq!(posture.facts.public_network_access, Some(true), "the other facts don't depend on this read");
    let asked = settings.asked.lock().unwrap().clone();
    (posture, asked)
}

fn told(posture: &CloudPosture) -> (Option<bool>, SourceState, Option<Message>) {
    let [source] = posture.sources.as_slice() else { panic!("one read of its own") };
    assert_eq!(source.source.as_str(), AUDIT_TRAIL_SOURCE);
    let reason = source.reason.as_ref().map(|reason| reason.source().unwrap().clone());
    (posture.facts.auditing_enabled, source.state, reason)
}

#[tokio::test]
async fn auditing_of_the_server_holds_for_the_database_and_only_both_can_say_that_there_is_none() {
    let of_server = "auditingSettings/default?api-version=2021-11-01";
    let of_database = "databases/shop/auditingSettings/default?api-version=2021-11-01";
    for (server, database, is_kept, expected) in [
        ("Enabled", "Disabled", true, vec![of_server]),
        ("Disabled", "Enabled", true, vec![of_server, of_database]),
        ("Disabled", "Disabled", false, vec![of_server, of_database]),
    ] {
        let (posture, asked) = posture_of("shop", auditing(server), auditing(database)).await;
        assert_eq!(told(&posture), (Some(is_kept), SourceState::Collected, None), "{server} {database}");
        assert_eq!(asked, expected);
    }
}

#[tokio::test]
async fn a_refusal_names_the_right_that_the_account_lacks() {
    let refused = || Some((403, json!({"error": {"code": "AuthorizationFailed"}})));
    for (server, database, right) in [
        (refused(), auditing("Enabled"), "Microsoft.Sql/servers/auditingSettings/read"),
        (auditing("Disabled"), refused(), "Microsoft.Sql/servers/databases/auditingSettings/read"),
    ] {
        let (posture, _) = posture_of("shop", server, database).await;
        let (is_kept, state, reason) = told(&posture);
        assert_eq!((is_kept, state), (None, SourceState::Unavailable));
        let reason = reason.unwrap().render();
        assert!(reason.contains(right), "{reason}");
    }
}

#[tokio::test(start_paused = true)]
async fn without_an_answer_that_can_be_read_nobody_knows() {
    let odd = json!({"properties": {"state": "Paused"}});
    for (server, database) in [
        (Some((503, Value::Null)), auditing("Disabled")),
        (auditing("Disabled"), Some((200, odd))),
        (auditing("Disabled"), None),
        (None, auditing("Disabled")),
    ] {
        let (posture, _) = posture_of("shop", server, database).await;
        assert_eq!(told(&posture), (None, SourceState::Unavailable, Some(unanswered())));
    }
}

#[tokio::test]
async fn a_name_that_leads_to_another_resource_is_never_asked_for() {
    let (posture, asked) = posture_of("..", auditing("Disabled"), auditing("Enabled")).await;
    assert_eq!(told(&posture), (None, SourceState::Unavailable, Some(unanswered())));
    assert_eq!(asked.len(), 1);
}
