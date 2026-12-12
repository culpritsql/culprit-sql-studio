use super::{
    AlertSeverity, AlertTransition, HttpMethod, OutboundHttpResponse, RecordedTransport, config, event,
    user_credentials,
};
use crate::{GitHubIssueSink, GitHubIssues};
use async_trait::async_trait;
use culprit_model::{Error, Result, t};
use culprit_notify::{NotificationRoute, NotificationSink, NotificationTransport, Notifier, OutboundHttpRequest};
use culprit_read::cancellation::CollectionCancellation;
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

const REPO: &str = "https://api.github.com/repos/acme/orders-service";

// Serve the requested slice of the current list. Once the first response is read,
// an operator closes its newest issue and the target moves forward one position.
struct Repository {
    open: Mutex<Vec<Value>>,
    push: Option<bool>,
    created: AtomicUsize,
    closed: AtomicUsize,
}

impl Repository {
    fn new(open: Vec<Value>, push: Option<bool>) -> Self {
        Self { open: Mutex::new(open), push, created: AtomicUsize::default(), closed: AtomicUsize::default() }
    }
}

#[async_trait]
impl NotificationTransport for Repository {
    async fn send_http(
        &self,
        request: OutboundHttpRequest<'_>,
        _: &CollectionCancellation,
    ) -> Result<OutboundHttpResponse> {
        let path = request.url.expose_secret().strip_prefix(REPO).unwrap();
        let (status, json) = match (request.method, path) {
            (HttpMethod::Get, path) if path.starts_with("/issues?") => {
                let query: std::collections::BTreeMap<_, _> =
                    path.split_once('?').unwrap().1.split('&').map(|pair| pair.split_once('=').unwrap()).collect();
                assert_eq!(query["labels"], "culprit");
                let count = query["per_page"].parse::<usize>().unwrap();
                let page = query.get("page").unwrap_or(&"1").parse::<usize>().unwrap();
                let mut open = self.open.lock().unwrap();
                let rows: Vec<_> = open.iter().skip((page - 1) * count).take(count).cloned().collect();
                if page == 1 && !open.is_empty() {
                    open.remove(0);
                }
                (200, json!(rows))
            }
            (HttpMethod::Get, "") => (200, json!({"permissions":{"push":self.push}})),
            (HttpMethod::Get | HttpMethod::Patch, "/labels/culprit") => (200, json!({"name":"culprit"})),
            (HttpMethod::Post, "/issues") => {
                self.created.fetch_add(1, Ordering::Relaxed);
                let labels = if self.push == Some(true) { json!([{"name":"culprit"}]) } else { json!([]) };
                (201, json!({"number":42, "labels":labels}))
            }
            (HttpMethod::Post, "/issues/42/labels") => (403, Value::Null),
            (HttpMethod::Patch, "/issues/11") => {
                self.closed.fetch_add(1, Ordering::Relaxed);
                (200, json!({"state":"closed"}))
            }
            _ => panic!("unexpected request: {:?} {path}", request.method),
        };
        Ok(OutboundHttpResponse { status, body: serde_json::to_vec(&json).unwrap() })
    }
}

async fn assert_shift(transition: AlertTransition) {
    let mut subjects: Vec<_> = (1..=10).map(|number| json!({"number":number,"body":"other"})).collect();
    subjects.push(json!({"number":11,"body":"<!-- culprit-alert:culprit:high-finding:0e90bc99b560bb6c8b28afde286a0658 -->\r\nours"}));
    let repo = Repository::new(subjects, Some(true));
    let result = GitHubIssueSink::new()
        .deliver(
            &event("shop", transition, AlertSeverity::High),
            &config(),
            &user_credentials(),
            &repo,
            &CollectionCancellation::default(),
        )
        .await
        .unwrap();
    assert_eq!(result.external_id.as_deref(), Some("11"));
    assert_eq!(repo.created.load(Ordering::Relaxed), 0);
    assert_eq!(repo.closed.load(Ordering::Relaxed), usize::from(transition.is_resolution()));
}

#[tokio::test]
async fn closing_another_issue_during_trigger_lookup_does_not_duplicate() {
    assert_shift(AlertTransition::Triggered).await;
}

#[tokio::test]
async fn closing_another_issue_during_resolution_lookup_does_not_skip_the_target() {
    assert_shift(AlertTransition::Resolved).await;
}

#[tokio::test]
async fn a_user_who_can_edit_labels_still_needs_confirmed_push_access() {
    for push in [Some(false), None] {
        let repo = Repository::new(vec![], push);
        let cancellation = CollectionCancellation::default();
        for token in ["ghp_classic", "github_pat_fine_grained", "ghu_app_user", "gho_oauth_user"] {
            let issues = GitHubIssues::new(REPO.into(), token.into(), &repo, &cancellation);
            let error = issues.create(&json!({})).await.unwrap_err();
            assert_eq!(repo.created.load(Ordering::Relaxed), 0);
            assert_eq!(error.message, t!("notify.github.push_required"));
        }
    }
}

#[tokio::test]
async fn dispatch_preserves_the_failure_hint_and_successful_issue_repair_warning() {
    let routes: Vec<NotificationRoute> = ["first", "second"]
        .map(|name| {
            serde_json::from_value(json!({
                "name":name,"sink":"github-issues","categories":["high-finding"],"settings": config()
            }))
            .unwrap()
        })
        .to_vec();
    let transport = RecordedTransport::with_replies(
        [
            (200, json!([])),
            (200, json!({"permissions":{"push":true}})),
            (200, json!({"name":"culprit"})),
            (201, json!({"number":42,"labels":[]})),
            (200, json!([])),
        ]
        .map(|(status, value)| Ok(OutboundHttpResponse { status, body: serde_json::to_vec(&value).unwrap() }))
        .into_iter()
        .chain([Err(Error::internal("route failure").with_hint("original hint"))]),
    );
    let error = Notifier::new()
        .with_sink(Arc::new(GitHubIssueSink::new()))
        .dispatch(
            &[event("shop", AlertTransition::Triggered, AlertSeverity::High)],
            &routes,
            &user_credentials(),
            &transport,
            &CollectionCancellation::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.message, "route failure");
    assert_eq!(
        error.hint,
        Some(format!("original hint\n{}", t!("notify.github.repair_label", number = "42", label = "culprit")))
    );
}
