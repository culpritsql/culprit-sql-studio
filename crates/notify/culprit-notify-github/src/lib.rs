//! GitHub Issues adapter creating, updating, and auto-closing deduplicated issues by `dedup_key` marker.

mod issues;

use async_trait::async_trait;
use culprit_auth::{CredentialResolver, https_origin};
use culprit_model::{Error, Result, t};
use culprit_notify::{
    AlertTransition, NotificationSink, NotificationTransport, SanitizedAlertEvent, SinkDeliveryReceipt,
    SinkRegistration, markdown_text,
};
use issues::{ALERT_LABEL, GitHubIssues};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::BTreeSet,
    sync::{Arc, Mutex, PoisonError},
};
use tokio_util::sync::CancellationToken;

const SINK_KIND: &str = "github-issues";
const MAX_CACHED_REPOSITORIES: usize = 256;

pub const REGISTRATION: SinkRegistration = SinkRegistration::new(SINK_KIND, || Arc::new(GitHubIssueSink::new()));

#[derive(Default)]
pub struct GitHubIssueSink {
    prepared_labels: Mutex<BTreeSet<(String, String)>>,
}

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

// GitHub issue titles recognize inline code, emoji and references. Keep such field values inside a single code span.
fn title_field(value: &str) -> Cow<'_, str> {
    if value.contains(['`', ':', '@', '#']) { code_span(value).into() } else { value.into() }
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
        Self::default()
    }

    fn is_label_ready(&self, key: &(String, String)) -> bool {
        self.prepared_labels.lock().unwrap_or_else(PoisonError::into_inner).contains(key)
    }

    fn set_label_ready(&self, key: (String, String), ready: bool) {
        let mut cache = self.prepared_labels.lock().unwrap_or_else(PoisonError::into_inner);
        if ready {
            if !cache.contains(&key) && cache.len() >= MAX_CACHED_REPOSITORIES {
                cache.clear();
            }
            cache.insert(key);
        } else {
            cache.remove(&key);
        }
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
            format!("- **{}:** {}", t!("notify.event.field_resource"), code_span(&event.resource_alias)),
            format!("- **{}:** `{}`", t!("notify.event.field_category"), event.category.slug()),
            format!("- **{}:** `{}`", t!("notify.event.field_severity"), event.severity.label()),
            format!("- **{}:** {}", t!("notify.event.field_observed"), code_span(&event.observed_at)),
            format!("- **{}:** {}", t!("notify.event.field_correlation_key"), code_span(&event.dedup_key)),
        ];
        if let Some(env) = &event.environment {
            lines.push(format!("- **{}:** {}", t!("notify.event.field_environment"), code_span(env)));
        }
        if let Some(statement) = &event.statement {
            let sql = statement.sql();
            lines.push(String::new());
            lines.push(format!("**{}:**", statement.label()));
            let fence = backtick_delimiter(sql, 3);
            lines.push(format!("{fence}sql\n{sql}\n{fence}"));
        }
        if let Some(fix) = &event.developer_action {
            lines.push(String::new());
            lines.push(format!("**{}:** {}", t!("notify.event.field_recommended_action"), markdown_text(fix)));
        }
        if let Some(verify) = &event.verification {
            lines.push(String::new());
            lines.push(format!("**{}:** {}", t!("notify.event.field_verification"), markdown_text(verify)));
        }
        if !event.proximity_marks.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "_{}:_ {}",
                t!("notify.event.field_nearby_timeline_marks"),
                markdown_text(&event.proximity_marks.join(", "))
            ));
        }
        if let Some(link) = &event.deep_link {
            lines.push(String::new());
            lines.push(format!("[{}]({})", t!("notify.event.inspect_action"), markdown_destination(link)));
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
        credentials.validate_secret(&cfg.token_credential)
    }

    async fn deliver(
        &self,
        event: &SanitizedAlertEvent,
        config: &Value,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<SinkDeliveryReceipt> {
        let (origin, cfg) = Self::parse_config(config)?;
        let token = credentials.secret(&cfg.token_credential)?;
        let marker = Self::fingerprint_marker(&event.dedup_key);

        let repository = format!("{origin}/repos/{}/{}", cfg.owner, cfg.repo);
        let cache_key = (repository.clone(), cfg.token_credential);
        let issues = GitHubIssues::new(repository, token, transport, cancellation);
        let existing = issues.find_open(&marker).await?;
        if let Some(number) = existing {
            if event.transition.is_resolution() {
                let goes_on = event.transition == AlertTransition::GoesOn;
                issues.close(number, goes_on.then(|| markdown_paragraph(&event.summary)).as_deref()).await?;
            } else if event.transition == AlertTransition::Happened {
                // Nobody closes the issue of something that was over at once. The next message about it has to be seen.
                issues.comment(number, &markdown_paragraph(&event.summary)).await?;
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
        let label_ready = self.is_label_ready(&cache_key);
        match issues.create_cached(&create_payload, label_ready).await {
            Ok((receipt, confirmed_label)) => {
                self.set_label_ready(cache_key, confirmed_label);
                Ok(receipt)
            }
            Err(error) => {
                self.set_label_ready(cache_key, false);
                Err(error)
            }
        }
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

    use super::{GitHubIssueSink, code_span, markdown_paragraph};
    use culprit_notify::{
        AlertCategory, AlertSeverity, AlertTransition, HttpMethod, NotificationSink, OutboundHttpResponse,
        RecordedTransport, RedactedAlertEvent, SanitizedAlertEvent,
        test_support::{StaticSecretCredentials, responsible},
    };
    use serde_json::{Value, json};
    use tokio_util::sync::CancellationToken;

    fn creds(token: &str) -> StaticSecretCredentials {
        StaticSecretCredentials::single("gh_bot", token)
    }

    fn user_credentials() -> StaticSecretCredentials {
        creds("ghp_testtoken")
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
            statement: Some(responsible("SELECT * FROM orders WHERE customer_id = ?")),
            course: None,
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

    #[test]
    fn a_name_from_outside_mentions_nobody_and_adds_no_markup() {
        const NAME: &str = "@octocat #7 <!channel> <@U1> [x](https://evil.example) `y` *b* <at>all</at>\n# next";
        let event: RedactedAlertEvent = serde_json::from_value(json!({
            "dedup_key": "shop", "category": "incident", "transition": "resolved", "severity": "high",
            "engine": "postgres", "resource_alias": NAME, "database_name": NAME, "environment": null,
            "headline": "", "summary": "", "statement": null, "victim_summary": null, "developer_action": null,
            "verification": null, "observed_at": "2026-11-25T12:00:00Z", "deep_link": null,
        }))
        .unwrap();
        let event = event.sanitized_in(&culprit_portable_roster::builtin_roster());
        let code = "`` @octocat #7 <!channel> <@U1> [x](https://evil.example) `y` *b* <at>all</at> # next ``";
        assert_eq!(super::title_field(&event.resource_alias), code);
        for plain in ["@octocat", "shop#7"] {
            assert_eq!(super::title_field(plain), format!("`{plain}`"));
        }
        let body = GitHubIssueSink::render_body(&event);
        assert!(body.lines().any(|line| line == format!("- **Resource:** {code}")), "{body}");
        let summary = r"\@octocat \#7 \<\!channel\> \<\@U1\> \[x\]\(https\://evil\.example\) \`y\` \*b\* \<at\>all\</at\> \# next";
        assert!(body.lines().any(|line| line.contains(summary)), "{body}");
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
        assert_eq!(triggered.dedup_key, "culprit:high-finding:480217663b13b00dde576b54983407d9");
        let marker = GitHubIssueSink::fingerprint_marker(&triggered.dedup_key);
        assert_eq!(marker, "<!-- culprit-alert:culprit:high-finding:480217663b13b00dde576b54983407d9 -->");
        assert_eq!(
            GitHubIssueSink::fingerprint_marker(r"shop\n-->`item`"),
            "<!-- culprit-alert-hex:73686f705c6e2d2d3e606974656d60 -->"
        );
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

        let created =
            sink.deliver(&triggered, &cfg, &user_credentials(), &transport, &CancellationToken::new()).await.unwrap();
        let calls = transport.calls();
        let issue: Value = serde_json::from_slice(calls[3].body.as_ref().unwrap().expose_secret()).unwrap();
        assert_eq!(issue["labels"], json!(["database", "culprit"]));
        assert_eq!(issue["title"], "[Culprit] orders-prod: High-severity finding");
        let body = issue["body"].as_str().unwrap();
        assert_eq!(body.lines().next(), Some(marker.as_str()));
        assert!(body.contains(r"- **Correlation key:** `culprit:high-finding:480217663b13b00dde576b54983407d9`"));
        assert!(body.lines().any(|line| line == "- **Resource:** `orders-prod`"));
        assert!(!body.contains("archive.example.org"));
        assert!(
            body.lines()
                .any(|line| line == r"Open the saved observation in Culprit to review the evidence and next steps\.")
        );
        assert_eq!(super::title_field("Missing index on `orders`"), "`` Missing index on `orders` ``");
        assert_eq!(code_span(r"shop\n-->`item`"), r"`` shop\n-->`item` ``");
        assert_eq!(
            super::markdown_destination("https://archive.example.org/item) [link](else"),
            "https://archive.example.org/item%29%20[link]%28else"
        );
        assert_eq!(
            markdown_paragraph(r#"shop\'s \"orders\" in \\staging [link](https://example.org) *bold* <!channel>"#),
            r#"shop\\'s \\"orders\\" in \\\\staging \[link\]\(https\://example\.org\) \*bold\* \<\!channel\>"#
        );
        assert_eq!(created.external_id.as_deref(), Some("77"));

        let resolved = event(unsafe_key, AlertTransition::Resolved, AlertSeverity::Info);
        assert_eq!(resolved.dedup_key, triggered.dedup_key);
        let closed =
            sink.deliver(&resolved, &cfg, &user_credentials(), &transport, &CancellationToken::new()).await.unwrap();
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
        let existing: Vec<_> = safe_keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let published = culprit_notify::deterministic_dedup_key(AlertCategory::HighFinding, &[key]);
                json!({ "number": index + 10, "body": format!("<!-- culprit-alert:{published} -->\nexisting") })
            })
            .collect();
        for (index, key) in safe_keys.iter().enumerate() {
            let legacy_marker = format!("<!-- culprit-alert:{key} -->");
            assert_eq!(GitHubIssueSink::fingerprint_marker(key), legacy_marker);
            let published = culprit_notify::deterministic_dedup_key(AlertCategory::HighFinding, &[key]);
            let canonical_marker = format!("<!-- culprit-alert:{published} -->");
            let mut issues = vec![
                json!({ "number": 1, "body": format!("<!-- culprit-alert:other -->\n{canonical_marker}") }),
                json!({ "number": 2, "body": format!("{canonical_marker} extra") }),
                json!({ "number": 3, "body": legacy_marker }),
            ];
            issues.extend_from_slice(&existing);
            let transport = RecordedTransport::with_replies([
                Ok(OutboundHttpResponse { status: 200, body: serde_json::to_vec(&issues).unwrap() }),
                Ok(OutboundHttpResponse { status: 200, body: Vec::new() }),
            ]);
            let resolution = event(key, AlertTransition::Resolved, AlertSeverity::Info);
            let receipt = sink
                .deliver(&resolution, &cfg, &user_credentials(), &transport, &CancellationToken::new())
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
