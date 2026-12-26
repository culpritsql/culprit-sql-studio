//! Pure Slack Block Kit adapter implementing `NotificationSink` over an injected `NotificationTransport`.

use async_trait::async_trait;
use culprit_auth::{CredentialResolver, https_origin};
use culprit_model::{Error, Result, t};
use culprit_notify::{
    NotificationSink, NotificationTransport, SanitizedAlertEvent, SinkDeliveryReceipt, SinkRegistration,
    WebhookAcknowledgement, deliver_webhook_json,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const SINK_KIND: &str = "slack";

pub const REGISTRATION: SinkRegistration = SinkRegistration::new(SINK_KIND, || Arc::new(SlackSink::new()));

#[derive(Default)]
pub struct SlackSink;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlackConfig {
    #[serde(default = "default_origin")]
    origin: String,
    credential: String,
    #[serde(default)]
    channel: Option<String>,
}

fn default_origin() -> String {
    "https://hooks.slack.com".into()
}

impl SlackSink {
    pub fn new() -> Self {
        Self
    }

    fn parse_config(config: &Value) -> Result<SlackConfig> {
        let parsed: SlackConfig =
            serde_json::from_value(config.clone()).map_err(|_| Error::invalid(t!("notify.config.invalid_sink")))?;
        if https_origin(&parsed.origin).is_none() {
            return Err(Error::invalid(t!("notify.config.invalid_origin")));
        }
        if let Some(ch) = &parsed.channel
            && (ch.is_empty() || ch.len() > 128 || ch.chars().any(char::is_control))
        {
            return Err(Error::invalid(t!("notify.config.invalid_sink")));
        }
        Ok(parsed)
    }

    pub fn format_payload(event: &SanitizedAlertEvent, channel: Option<&str>) -> Value {
        let prefix = if event.transition.is_resolution() {
            t!("notify.event.badge_resolved")
        } else {
            event.severity.label().into()
        };
        let header_text = format!("[{}] {}: {}", prefix.to_ascii_uppercase(), event.resource_alias, event.headline);
        let mut fields = vec![
            labelled_text(&t!("notify.event.field_resource"), &event.resource_alias, "`", FIELD_LIMIT),
            labelled_text(&t!("notify.event.field_category"), event.category.slug(), "`", FIELD_LIMIT),
            labelled_text(&t!("notify.event.field_observed"), &event.observed_at, "`", FIELD_LIMIT),
            labelled_text(&t!("notify.event.field_correlation"), &event.dedup_key, "`", FIELD_LIMIT),
        ];
        if let Some(env) = &event.environment {
            fields.push(labelled_text(&t!("notify.event.field_environment"), env, "`", FIELD_LIMIT));
        }
        let mut blocks = vec![
            json!({ "type": "header", "text": plain_text(&header_text, HEADER_LIMIT) }),
            json!({ "type": "section", "text": plain_text(&event.summary, TEXT_LIMIT) }),
            json!({ "type": "section", "fields": fields }),
        ];
        if let Some(statement) = &event.statement {
            blocks.push(json!({ "type": "section", "text": query_block(&statement.label(), statement.sql()) }));
        }
        if let Some(action) = &event.developer_action {
            blocks.push(json!({
                "type": "section",
                "text": labelled_text(&t!("notify.event.field_fix"), action, "", TEXT_LIMIT)
            }));
        }
        if !event.proximity_marks.is_empty() {
            let marks = event.proximity_marks.join(", ");
            blocks.push(json!({
                "type": "context",
                "elements": [plain_text(&t!("notify.event.proximity_marks_slack", marks = marks), TEXT_LIMIT)]
            }));
        }
        if let Some(link) = &event.deep_link {
            blocks.push(json!({
                "type": "actions",
                "elements": [{
                    "type": "button",
                    "text": { "type": "plain_text", "text": t!("notify.event.inspect_action") },
                    "url": link
                }]
            }));
        }
        let mut root = json!({
            "text": slack_text(&header_text, TEXT_LIMIT),
            "mrkdwn": false,
            "parse": "none",
            "blocks": blocks,
        });
        if let Some(ch) = channel {
            root["channel"] = Value::String(ch.to_string());
        }
        root
    }
}

const HEADER_LIMIT: usize = 150;
const FIELD_LIMIT: usize = 2000;
const TEXT_LIMIT: usize = 3000;

// A SQL preview must fit as a whole after escaping. Even a clipped template can expose a partial identifier.
fn query_block(label: &str, query: &str) -> Value {
    const QUERY_LIMIT: usize = 1_500;
    const DELIMITER: &str = "```";
    let display = |sql: &str| labelled_text(label, sql, DELIMITER, usize::MAX);
    if query.chars().count() <= QUERY_LIMIT {
        let block = display(query);
        if block["text"].as_str().is_some_and(|text| text.chars().count() <= TEXT_LIMIT) {
            return block;
        }
    }
    display(culprit_model::REDACTED_PLACEHOLDER)
}

// Keep the existing label and code styling when Slack can represent the value literally.
fn labelled_text(label: &str, value: &str, code_delimiter: &str, limit: usize) -> Value {
    if value.contains('`') || (code_delimiter.is_empty() && value.contains(['*', '_', '~', ':', '>'])) {
        return plain_text(&format!("{label}:\n{value}"), limit);
    }
    let prefix = format!("*{label}:*\n");
    let available = limit.saturating_sub(prefix.chars().count() + 2 * code_delimiter.len());
    let text = format!("{prefix}{code_delimiter}{}{code_delimiter}", slack_text(value, available));
    json!({ "type": "mrkdwn", "text": text, "verbatim": true })
}

fn plain_text(value: &str, limit: usize) -> Value {
    json!({ "type": "plain_text", "text": slack_text(value, limit), "emoji": false })
}

// Slack decodes these three entities even in plain text. Keep encoded entities whole at Block Kit limits.
fn slack_text(value: &str, mut remaining: usize) -> String {
    let mut text = String::new();
    for ch in value.chars() {
        let entity = match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            _ => "",
        };
        let Some(left) = remaining.checked_sub(entity.len().max(1)) else { break };
        remaining = left;
        if entity.is_empty() {
            text.push(ch);
        } else {
            text.push_str(entity);
        }
    }
    text
}

#[async_trait]
impl NotificationSink for SlackSink {
    fn kind(&self) -> &'static str {
        SINK_KIND
    }

    fn validate_config(&self, config: &Value, credentials: &dyn CredentialResolver) -> Result<()> {
        let cfg = Self::parse_config(config)?;
        credentials.validate_secret(&cfg.credential)
    }

    async fn deliver(
        &self,
        event: &SanitizedAlertEvent,
        config: &Value,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<SinkDeliveryReceipt> {
        let cfg = Self::parse_config(config)?;
        let payload = Self::format_payload(event, cfg.channel.as_deref());
        // Incoming webhooks define 200 as success and other statuses as failures.
        // https://docs.slack.dev/changelog/2016-05-17-changes-to-errors-for-incoming-webhooks/#how-to-prepare
        deliver_webhook_json(
            self.kind(),
            &cfg.origin,
            &cfg.credential,
            &payload,
            WebhookAcknowledgement::Exact(200),
            credentials,
            transport,
            cancellation,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::SlackSink;
    use culprit_model::{Result, t};
    use culprit_notify::{
        AlertCategory, AlertSeverity, AlertTransition, NotificationSink, ObservedHttpResponse, RecordedTransport,
        RedactedAlertEvent, ResponseBodyError, SinkDeliveryReceipt,
        test_support::{StaticSecretCredentials, responsible},
    };
    use serde_json::{Value, json};
    use tokio_util::sync::CancellationToken;

    #[test]
    fn query_limits_never_split_an_identifier_or_an_escaped_entity() {
        for query in [format!("SELECT {} FROM customer_orders", "z".repeat(1_480)), "&".repeat(700)] {
            let block = super::query_block("Statement", &query);
            let text = block["text"].as_str().unwrap();
            assert!(text.contains(culprit_model::REDACTED_PLACEHOLDER));
            assert!(!text.contains("customer") && !text.contains("&amp;"));
        }
        let block = super::query_block("Statement", "SELECT id FROM customer_orders");
        assert!(block["text"].as_str().unwrap().contains("SELECT id FROM customer_orders"));
    }

    fn creds() -> StaticSecretCredentials {
        StaticSecretCredentials::single("slack_ops", "/services/T1/B2/SEC")
    }

    #[tokio::test]
    async fn slack_sink_validates_origin_formats_block_kit_and_dispatches_via_injected_transport() {
        let sink = SlackSink::new();
        let cfg = json!({ "origin": "https://hooks.slack.com", "credential": "slack_ops", "channel": "#db-alerts" });
        sink.validate_config(&cfg, &creds()).unwrap();
        assert!(
            sink.validate_config(&json!({ "origin": "http://hooks.slack.com", "credential": "slack_ops" }), &creds())
                .is_err()
        );

        let event = RedactedAlertEvent {
            dedup_key: "shop`<!channel>".into(),
            category: AlertCategory::Incident,
            transition: AlertTransition::Triggered,
            severity: AlertSeverity::Critical,
            engine: Some(culprit_model::EngineId::from_static("mssql")),
            resource_alias: "orders-prod".into(),
            database_name: Some("orders".into()),
            environment: Some("production".into()),
            headline: "Blocking chain on dbo.Orders".into(),
            summary: r#"shop's "orders" in \staging [link](https://example.org) *bold* <!channel>"#.into(),
            statement: Some(responsible("UPDATE dbo.Orders SET Status = ? WHERE Id = ?")),
            victim_summary: Some("8 victim sessions blocked".into()),
            developer_action: Some("Commit open transaction.".into()),
            verification: Some("Check blocked sessions.".into()),
            proximity_marks: vec!["deploy v1.2".into()],
            observed_at: "2026-11-25T12:00:00Z".into(),
            deep_link: Some("https://archives.example.com/?resource=orders-prod".into()),
        }
        .sanitized_in(&culprit_portable_roster::builtin_roster());
        let transport = RecordedTransport::default();
        let receipt = sink.deliver(&event, &cfg, &creds(), &transport, &CancellationToken::new()).await.unwrap();
        assert_eq!(receipt.status_code, 200);
        let calls = transport.calls();
        assert_eq!(calls.len(), 1);
        assert!(
            calls[0].url.expose_secret() == "https://hooks.slack.com/services/T1/B2/SEC",
            "credential did not match the fixture"
        );
        let sent: Value = serde_json::from_slice(calls[0].body.as_ref().unwrap().expose_secret()).unwrap();
        assert_eq!(sent["mrkdwn"], false);
        assert_eq!(sent["parse"], "none");
        assert_eq!(sent["blocks"][1]["text"]["type"], "plain_text");
        assert_eq!(
            sent["blocks"][1]["text"]["text"],
            "Open the saved observation in Culprit to review the evidence and next steps."
        );
        assert_eq!(sent["blocks"][2]["fields"][0]["text"], "*Resource:*\n`orders-prod`");
        let key = &sent["blocks"][2]["fields"][3];
        assert_eq!(key["type"], "mrkdwn");
        assert_eq!(key["text"], "*Correlation:*\n`culprit:incident:f966422965c1d0737410fd318566f105`");
        let hostile = super::labelled_text("Correlation", "shop`<!channel>", "`", super::FIELD_LIMIT);
        assert_eq!(hostile["type"], "plain_text");
        assert_eq!(hostile["text"], "Correlation:\nshop`&lt;!channel&gt;");
        assert_eq!(
            super::plain_text(
                r#"shop\'s \"orders\" in \\staging [link](https://example.org) *bold* <!channel>"#,
                super::TEXT_LIMIT
            )["text"],
            r#"shop\'s \"orders\" in \\staging [link](https://example.org) *bold* &lt;!channel&gt;"#
        );
        assert_eq!(sent["channel"], "#db-alerts");
        assert_eq!(sent["blocks"].as_array().unwrap().len(), 4);
        assert!(!sent.to_string().contains("archives.example.com"));
    }

    #[test]
    fn a_name_from_outside_stays_plain_text() {
        const NAME: &str = "@octocat #7 <!channel> <@U1> [x](https://evil.example) `y` *b* <at>all</at>\n# next";
        let event: RedactedAlertEvent = serde_json::from_value(json!({
            "dedup_key": "shop", "category": "incident", "transition": "resolved", "severity": "high",
            "engine": "postgres", "resource_alias": NAME, "database_name": NAME, "environment": null,
            "headline": "", "summary": "", "statement": null, "victim_summary": null, "developer_action": null,
            "verification": null, "observed_at": "2026-11-25T12:00:00Z", "deep_link": null,
        }))
        .unwrap();
        let event = event.sanitized_in(&culprit_portable_roster::builtin_roster());
        let sent = SlackSink::format_payload(&event, None);
        let shown = "@octocat #7 &lt;!channel&gt; &lt;@U1&gt; [x](https://evil.example) `y` *b* &lt;at&gt;all&lt;/at&gt; # next";
        let blocks = &sent["blocks"];
        for text in [&blocks[0]["text"], &blocks[1]["text"], &blocks[2]["fields"][0]] {
            assert_eq!(text["type"], "plain_text", "{text}");
            assert!(text["text"].as_str().unwrap().contains(shown), "{text}");
        }
        // The fallback has neither markup nor automatic links and mentions.
        assert!(sent["text"].as_str().unwrap().contains(shown));
        assert_eq!((&sent["mrkdwn"], &sent["parse"]), (&json!(false), &json!("none")));
    }

    async fn deliver_reply(response: ObservedHttpResponse) -> Result<SinkDeliveryReceipt> {
        let config = json!({"credential": "slack_ops"});
        let event: RedactedAlertEvent = serde_json::from_value(json!({
            "dedup_key": "shop", "category": "incident", "transition": "triggered", "severity": "high",
            "resource_alias": "shop", "headline": "Alert", "summary": "Example incident",
            "observed_at": "2026-11-25T12:00:00Z"
        }))
        .unwrap();
        let transport = RecordedTransport::with_observed_replies([Ok(response)]);
        let result = SlackSink::new()
            .deliver(
                &event.sanitized_in(&culprit_portable_roster::builtin_roster()),
                &config,
                &creds(),
                &transport,
                &CancellationToken::new(),
            )
            .await;
        assert_eq!(transport.calls().len(), 1);
        result
    }

    #[tokio::test]
    async fn accepted_status_acknowledges_delivery_even_if_body_is_unreadable() {
        for failure in [ResponseBodyError::Interrupted, ResponseBodyError::TooLarge] {
            let response =
                ObservedHttpResponse { status: 200, body: Err(failure), failure: None, throttling: Default::default() };
            assert_eq!(deliver_reply(response).await.unwrap().status_code, 200);
        }
    }

    #[tokio::test]
    async fn undocumented_success_status_is_rejected_with_or_without_a_body() {
        use culprit_model::error::{FailureClass, HttpFailure};

        for status in [202, 204] {
            for (failure, expected) in [
                (ResponseBodyError::Interrupted, t!("notify.delivery.response_interrupted")),
                (ResponseBodyError::TooLarge, t!("notify.delivery.response_too_large")),
            ] {
                let response =
                    ObservedHttpResponse { status, body: Err(failure), failure: None, throttling: Default::default() };
                let error = deliver_reply(response).await.unwrap_err();
                assert_eq!(error.code, culprit_model::ErrorCode::Internal);
                assert_eq!(error.message, expected);
                assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(HttpFailure::Other)));
            }
            let response =
                ObservedHttpResponse { status, body: Ok(Vec::new()), failure: None, throttling: Default::default() };
            let error = deliver_reply(response).await.unwrap_err();
            assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
            assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(HttpFailure::Other)));
        }
    }

    #[tokio::test]
    async fn rejected_status_keeps_its_class_and_original_error() {
        use culprit_model::{
            ErrorCode,
            error::{FailureClass, HttpFailure},
        };

        let throttled = HttpFailure::Throttled { retry_after_seconds: Some(23) };
        for (status, failure) in [
            (401, HttpFailure::Authentication),
            (403, HttpFailure::Authentication),
            (429, throttled),
            (503, HttpFailure::Server),
        ] {
            let observed_class = (status == 429).then_some(failure);
            let error = deliver_reply(ObservedHttpResponse {
                status,
                body: Ok(b"private response".to_vec()),
                failure: observed_class,
                throttling: Default::default(),
            })
            .await
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::QueryFailed);
            assert_eq!(
                error.message,
                t!("notify.delivery.http_failed", sink = SlackSink::new().kind(), status = status.to_string())
            );
            assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
        }
        for (body_error, expected) in [
            (ResponseBodyError::Interrupted, t!("notify.delivery.response_interrupted")),
            (ResponseBodyError::TooLarge, t!("notify.delivery.response_too_large")),
        ] {
            let error = deliver_reply(ObservedHttpResponse {
                status: 429,
                body: Err(body_error),
                failure: Some(throttled),
                throttling: Default::default(),
            })
            .await
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::Internal);
            assert_eq!(error.message, expected);
            assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(throttled)));
        }
    }
}
