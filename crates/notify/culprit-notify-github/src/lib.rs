//! GitHub Issues adapter creating, updating, and auto-closing deduplicated issues by `dedup_key` marker.

mod issues;

use async_trait::async_trait;
use culprit_auth::{CredentialResolver, https_origin};
use culprit_model::{Error, Result, t};
use culprit_notify::{
    NotificationSink, NotificationTransport, SanitizedAlertEvent, SinkDeliveryReceipt, markdown_text,
};
use culprit_read::cancellation::CollectionCancellation;
use issues::{ALERT_LABEL, GitHubIssues};
use serde::Deserialize;
use serde_json::{Value, json};
use std::borrow::Cow;

const SINK_KIND: &str = "github-issues";

#[derive(Default)]
pub struct GitHubIssueSink;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitHubConfig {
    #[serde(default = "default_api_origin")]
    api_origin: String,
    owner: String,
    repo: String,
    token_credential: String,
    #[serde(default)]
    labels: Vec<String>,
}

fn default_api_origin() -> String {
    "https://api.github.com".into()
}

fn valid_repo_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value != "."
        && value != ".."
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn backtick_delimiter(value: &str, minimum: usize) -> String {
    let longest = value.split(|ch| ch != '`').map(str::len).max().unwrap_or(0);
    "`".repeat(minimum.max(longest + 1))
}

fn code_span(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let ticks = backtick_delimiter(value, 1);
    let would_trim_spaces = value.starts_with(' ') && value.ends_with(' ') && !value.bytes().all(|b| b == b' ');
    if value.contains('`') || would_trim_spaces {
        format!("{ticks} {value} {ticks}")
    } else {
        format!("{ticks}{value}{ticks}")
    }
}

fn markdown_paragraph(value: &str) -> String {
    // An initial character reference keeps leading spaces in the text of a paragraph at column zero.
    match value.strip_prefix(' ') {
        Some(rest) => format!("&#32;{}", markdown_text(rest)),
        None => markdown_text(value),
    }
}

// GitHub issue titles recognize inline code and emoji. Keep such field values inside a single code span.
fn title_field(value: &str) -> Cow<'_, str> {
    if value.contains(['`', ':']) { code_span(value).into() } else { value.into() }
}

fn markdown_destination(url: &str) -> String {
    url.replace('&', "&amp;")
        .replace('\\', "%5C")
        .replace('(', "%28")
        .replace(')', "%29")
        .replace('<', "%3C")
        .replace('>', "%3E")
        .replace(' ', "%20")
}

impl GitHubIssueSink {
    pub fn new() -> Self {
        Self
    }

    fn parse_config(config: &Value) -> Result<(String, GitHubConfig)> {
        let parsed: GitHubConfig =
            serde_json::from_value(config.clone()).map_err(|_| Error::invalid(t!("notify.config.invalid_sink")))?;
        let canonical =
            https_origin(&parsed.api_origin).ok_or_else(|| Error::invalid(t!("notify.config.invalid_origin")))?;
        if !valid_repo_segment(&parsed.owner)
            || !valid_repo_segment(&parsed.repo)
            || parsed.labels.len() > 16
            || parsed.labels.iter().any(|l| l.is_empty() || l.len() > 64 || l.chars().any(char::is_control))
        {
            return Err(Error::invalid(t!("notify.config.invalid_sink")));
        }
        Ok((canonical, parsed))
    }

    pub fn fingerprint_marker(dedup_key: &str) -> String {
        // The marker occupies its own HTML comment line. Keep the original marker for every safe key.
        if dedup_key.contains(['\r', '\n', '\0'])
            || ["<!--", "-->", "--!>"].iter().any(|delimiter| dedup_key.contains(delimiter))
        {
            let hex: String = dedup_key.bytes().map(|byte| format!("{byte:02x}")).collect();
            return format!("<!-- culprit-alert-hex:{hex} -->");
        }
        format!("<!-- culprit-alert:{dedup_key} -->")
    }

    fn render_body(event: &SanitizedAlertEvent) -> String {
        let mut lines = vec![
            Self::fingerprint_marker(&event.dedup_key),
            format!("### {}", markdown_text(&event.headline)),
            String::new(),
            markdown_paragraph(&event.summary),
            String::new(),
            format!("- **Resource:** {}", code_span(&event.resource_alias)),
            format!("- **Category:** `{}`", event.category.slug()),
            format!("- **Severity:** `{}`", event.severity.label()),
            format!("- **Observed:** {}", code_span(&event.observed_at)),
            format!("- **Correlation key:** {}", code_span(&event.dedup_key)),
        ];
        if let Some(env) = &event.environment {
            lines.push(format!("- **Environment:** {}", code_span(env)));
        }
        if let Some(sql) = &event.culprit_query {
            lines.push(String::new());
            lines.push("**Redacted SQL:**".into());
            let fence = backtick_delimiter(sql, 3);
            lines.push(format!("{fence}sql\n{sql}\n{fence}"));
        }
        if let Some(fix) = &event.developer_action {
            lines.push(String::new());
            lines.push(format!("**Recommended action:** {}", markdown_text(fix)));
        }
        if let Some(verify) = &event.verification {
            lines.push(String::new());
            lines.push(format!("**Verification:** {}", markdown_text(verify)));
        }
        if !event.proximity_marks.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "_Nearby timeline marks (proximity only, not proof):_ {}",
                markdown_text(&event.proximity_marks.join(", "))
            ));
        }
        if let Some(link) = &event.deep_link {
            lines.push(String::new());
            lines.push(format!("[Inspect in Culprit]({})", markdown_destination(link)));
        }
        lines.join("\n")
    }
}

#[async_trait]
impl NotificationSink for GitHubIssueSink {
    fn kind(&self) -> &'static str {
        SINK_KIND
    }

    fn validate_config(&self, config: &Value, credentials: &dyn CredentialResolver) -> Result<()> {
        let (_, cfg) = Self::parse_config(config)?;
        credentials.validate_password(&cfg.token_credential)
    }

    async fn deliver(
        &self,
        event: &SanitizedAlertEvent,
        config: &Value,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CollectionCancellation,
    ) -> Result<SinkDeliveryReceipt> {
        let (origin, cfg) = Self::parse_config(config)?;
        let token = credentials.password(&cfg.token_credential)?;
        let marker = Self::fingerprint_marker(&event.dedup_key);

        let issues = GitHubIssues::new(
            format!("{origin}/repos/{}/{}", cfg.owner, cfg.repo),
            token.password,
            transport,
            cancellation,
        );
        let existing = issues.find_open(&marker).await?;
        if let Some(number) = existing {
            if event.transition.is_resolution() {
                issues.close(number).await?;
            }
            return Ok(receipt(200, Some(number), None));
        }
        if event.transition.is_resolution() {
            return Ok(receipt(200, None, None));
        }

        let mut labels = cfg.labels;
        if !labels.iter().any(|label| label.eq_ignore_ascii_case(ALERT_LABEL)) {
            labels.push(ALERT_LABEL.into());
        }
        let create_payload = json!({
            "title": format!("[Culprit] {}: {}", title_field(&event.resource_alias), title_field(&event.headline)),
            "body": Self::render_body(event),
            "labels": labels,
        });
        issues.create(&create_payload).await
    }
}

fn receipt(status_code: u16, number: Option<u64>, warning: Option<String>) -> SinkDeliveryReceipt {
    SinkDeliveryReceipt {
        sink_kind: SINK_KIND.into(),
        status_code,
        external_id: number.map(|n| n.to_string()),
        warning,
    }
}

#[cfg(test)]
mod tests {
    mod delivery;
    mod lookup;

    use super::*;
    use culprit_auth::{BearerTokenProvider, DatabaseTokenProvider, PasswordCredential};
    use culprit_notify::{
        AlertCategory, AlertSeverity, AlertTransition, HttpMethod, OutboundHttpResponse, RecordedTransport,
        RedactedAlertEvent,
    };
    use std::sync::Arc;

    struct Creds(culprit_model::Secret);
    fn user_credentials() -> Creds {
        Creds("ghp_testtoken".into())
    }

    impl CredentialResolver for Creds {
        fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
            Err(Error::invalid("no"))
        }
        fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
            Err(Error::invalid("no"))
        }
        fn validate_password(&self, profile: &str) -> Result<()> {
            (profile == "gh_bot").then_some(()).ok_or_else(|| Error::invalid("missing"))
        }
        fn password(&self, profile: &str) -> Result<PasswordCredential> {
            self.validate_password(profile)?;
            Ok(PasswordCredential { username: "bot".into(), password: self.0.copy_secret() })
        }
    }

    fn config() -> Value {
        json!({
            "owner": "acme",
            "repo": "orders-service",
            "token_credential": "gh_bot",
            "labels": ["database"]
        })
    }

    fn event(key: &str, transition: AlertTransition, severity: AlertSeverity) -> SanitizedAlertEvent {
        RedactedAlertEvent {
            dedup_key: key.into(),
            category: AlertCategory::HighFinding,
            transition,
            severity,
            engine: Some(culprit_model::EngineId::from_static("postgres")),
            resource_alias: "orders-prod".into(),
            database_name: Some("orders".into()),
            environment: Some("production".into()),
            headline: "Missing index on `orders`".into(),
            summary: r#"shop's "orders" in \staging [link](https://example.org) *bold* <!channel>"#.into(),
            culprit_query: Some("SELECT * FROM orders WHERE customer_id = ?".into()),
            victim_summary: None,
            developer_action: Some("CREATE INDEX CONCURRENTLY ...".into()),
            verification: None,
            proximity_marks: Vec::new(),
            observed_at: "2026-11-25T12:00:00Z".into(),
            deep_link: Some("https://archive.example.org/item) [link](else".into()),
        }
        .sanitized_in(&culprit_portable_roster::builtin_roster())
    }

    #[test]
    fn markdown_preserves_significant_spaces() {
        assert_eq!(code_span(" shop "), "`  shop  `");
        assert_eq!(code_span(" shop"), "` shop`");
        assert_eq!(code_span("shop "), "`shop `");
        assert_eq!(code_span("   "), "`   `");
        assert_eq!(markdown_paragraph("    shop"), "&#32;   shop");
    }

    #[tokio::test]
    async fn github_sink_creates_issue_with_marker_and_closes_matching_issue_on_resolution() {
        let sink = GitHubIssueSink::new();
        let cfg = config();
        sink.validate_config(&cfg, &user_credentials()).unwrap();
        assert!(
            sink.validate_config(
                &json!({
                    "owner": "../evil",
                    "repo": "orders-service",
                    "token_credential": "gh_bot"
                }),
                &user_credentials()
            )
            .is_err()
        );

        let unsafe_key = "shop\n-->`item`";
        let triggered = event(unsafe_key, AlertTransition::Triggered, AlertSeverity::High);
        assert_eq!(triggered.dedup_key, r"shop\n-->`item`");
        let marker = GitHubIssueSink::fingerprint_marker(&triggered.dedup_key);
        assert_eq!(marker, "<!-- culprit-alert-hex:73686f705c6e2d2d3e606974656d60 -->");
        let transport = RecordedTransport::with_replies([
            Ok(OutboundHttpResponse { status: 200, body: b"[]".to_vec() }),
            Ok(OutboundHttpResponse { status: 200, body: br#"{"permissions":{"push":true}}"#.to_vec() }),
            Ok(OutboundHttpResponse { status: 200, body: br#"{"name":"culprit"}"#.to_vec() }),
            Ok(OutboundHttpResponse { status: 201, body: br#"{"number":77,"labels":[{"name":"culprit"}]}"#.to_vec() }),
            Ok(OutboundHttpResponse {
                status: 200,
                body: serde_json::to_vec(&json!([{ "number": 77, "body": format!("{marker}\nexisting") }])).unwrap(),
            }),
            Ok(OutboundHttpResponse {
                status: 200,
                body: serde_json::to_vec(&json!({ "number": 77, "state": "closed" })).unwrap(),
            }),
        ]);

        let created = sink
            .deliver(&triggered, &cfg, &user_credentials(), &transport, &CollectionCancellation::default())
            .await
            .unwrap();
        let calls = transport.calls();
        let issue: Value = serde_json::from_slice(calls[3].body.as_ref().unwrap().expose_secret()).unwrap();
        assert_eq!(issue["labels"], json!(["database", "culprit"]));
        assert_eq!(issue["title"], "[Culprit] orders-prod: `` Missing index on `orders` ``");
        let body = issue["body"].as_str().unwrap();
        assert_eq!(body.lines().next(), Some(marker.as_str()));
        assert!(body.contains(r"- **Correlation key:** `` shop\n-->`item` ``"));
        assert!(body.ends_with("[Inspect in Culprit](https://archive.example.org/item%29%20[link]%28else)"));
        assert!(body.lines().any(|line| line
            == r#"shop\\'s \\"orders\\" in \\\\staging \[link\]\(https\://example\.org\) \*bold\* \<\!channel\>"#));
        assert_eq!(created.external_id.as_deref(), Some("77"));

        let resolved = event(unsafe_key, AlertTransition::Resolved, AlertSeverity::Info);
        let closed = sink
            .deliver(&resolved, &cfg, &user_credentials(), &transport, &CollectionCancellation::default())
            .await
            .unwrap();
        assert_eq!(closed.external_id.as_deref(), Some("77"));
        assert_eq!(transport.calls().len(), 6);
        assert_eq!(transport.calls()[5].method, HttpMethod::Patch);
    }

    #[tokio::test]
    async fn resolutions_match_only_their_own_verbatim_marker_on_the_first_line() {
        let sink = GitHubIssueSink::new();
        let cfg = config();
        let builtin = culprit_notify::deterministic_dedup_key(AlertCategory::Incident, &["shop"]);
        let safe_keys = ["shop%ops", "shop%25ops", &builtin, "a--b<c>d", "hex:73686f70"];
        let existing: Vec<_> = safe_keys.iter().enumerate().map(|(index, key)| {
            json!({ "number": index + 10, "body": format!("<!-- culprit-alert:{key} -->\nexisting") })
        }).collect();
        for (index, key) in safe_keys.iter().enumerate() {
            let legacy_marker = format!("<!-- culprit-alert:{key} -->");
            assert_eq!(GitHubIssueSink::fingerprint_marker(key), legacy_marker);
            let mut issues = vec![
                json!({ "number": 1, "body": format!("<!-- culprit-alert:other -->\n{legacy_marker}") }),
                json!({ "number": 2, "body": format!("{legacy_marker} extra") }),
            ];
            issues.extend_from_slice(&existing);
            let transport = RecordedTransport::with_replies([
                Ok(OutboundHttpResponse { status: 200, body: serde_json::to_vec(&issues).unwrap() }),
                Ok(OutboundHttpResponse { status: 200, body: Vec::new() }),
            ]);
            let resolution = event(key, AlertTransition::Resolved, AlertSeverity::Info);
            let receipt = sink
                .deliver(&resolution, &cfg, &user_credentials(), &transport, &CollectionCancellation::default())
                .await
                .unwrap();
            let number = index + 10;
            assert_eq!(receipt.external_id, Some(number.to_string()));
            assert_eq!(
                transport.calls()[1].url.expose_secret(),
                format!("https://api.github.com/repos/acme/orders-service/issues/{number}")
            );
        }
    }
}
