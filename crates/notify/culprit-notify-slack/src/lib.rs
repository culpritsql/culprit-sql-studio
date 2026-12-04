//! Pure Slack Block Kit adapter implementing `NotificationSink` over an injected `NotificationTransport`.

use async_trait::async_trait;
use culprit_auth::{CredentialResolver, https_origin};
use culprit_model::{Error, Result, t};
use culprit_notify::{
    HttpMethod, MAX_ALERT_RESPONSE_BYTES, NotificationSink, NotificationTransport, OutboundHttpRequest,
    SanitizedAlertEvent, SinkDeliveryReceipt, resolve_secret_endpoint,
};
use culprit_read::cancellation::CollectionCancellation;
use serde::Deserialize;
use serde_json::{Value, json};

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
        let prefix = if event.transition.is_resolution() { "RESOLVED" } else { event.severity.label() };
        let header_text = format!("[{}] {}: {}", prefix.to_ascii_uppercase(), event.resource_alias, event.headline);
        let mut fields = vec![
            labelled_text("Resource", &event.resource_alias, "`", FIELD_LIMIT),
            labelled_text("Category", event.category.slug(), "`", FIELD_LIMIT),
            labelled_text("Observed", &event.observed_at, "`", FIELD_LIMIT),
            labelled_text("Correlation", &event.dedup_key, "`", FIELD_LIMIT),
        ];
        if let Some(env) = &event.environment {
            fields.push(labelled_text("Environment", env, "`", FIELD_LIMIT));
        }
        let mut blocks = vec![
            json!({ "type": "header", "text": plain_text(&header_text, HEADER_LIMIT) }),
            json!({ "type": "section", "text": plain_text(&event.summary, TEXT_LIMIT) }),
            json!({ "type": "section", "fields": fields }),
        ];
        if let Some(query) = &event.culprit_query {
            let query: String = query.chars().take(1500).collect();
            blocks.push(json!({
                "type": "section",
                "text": labelled_text("Redacted culprit SQL", &query, "```", TEXT_LIMIT)
            }));
        }
        if let Some(action) = &event.developer_action {
            blocks.push(json!({ "type": "section", "text": labelled_text("Fix", action, "", TEXT_LIMIT) }));
        }
        if !event.proximity_marks.is_empty() {
            let marks = event.proximity_marks.join(", ");
            blocks.push(json!({
                "type": "context",
                "elements": [plain_text(&format!("Nearby timeline marks (proximity, not proof): {marks}"), TEXT_LIMIT)]
            }));
        }
        if let Some(link) = &event.deep_link {
            blocks.push(json!({
                "type": "actions",
                "elements": [{
                    "type": "button",
                    "text": { "type": "plain_text", "text": "Inspect in Culprit" },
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
        "slack"
    }

    fn validate_config(&self, config: &Value, credentials: &dyn CredentialResolver) -> Result<()> {
        let cfg = Self::parse_config(config)?;
        credentials.validate_password(&cfg.credential)
    }

    async fn deliver(
        &self,
        event: &SanitizedAlertEvent,
        config: &Value,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CollectionCancellation,
    ) -> Result<SinkDeliveryReceipt> {
        let cfg = Self::parse_config(config)?;
        let secret = credentials.password(&cfg.credential)?;
        let url = resolve_secret_endpoint(&cfg.origin, &secret.password)?;
        let payload = Self::format_payload(event, cfg.channel.as_deref());
        let body = serde_json::to_vec(&payload).map_err(|_| Error::internal(t!("notify.delivery.encode_failed")))?;
        let response = transport
            .send_http_observed(
                OutboundHttpRequest {
                    method: HttpMethod::Post,
                    url,
                    headers: vec![("Content-Type", "application/json".into())],
                    body: Some(culprit_model::Secret::new(body)),
                    max_response_bytes: MAX_ALERT_RESPONSE_BYTES,
                },
                cancellation,
            )
            .await?;
        // Incoming webhooks define 200 as success and other statuses as failures.
        // https://docs.slack.dev/changelog/2016-05-17-changes-to-errors-for-incoming-webhooks/#how-to-prepare
        let status_code = response.delivery_status_for_acknowledgement(self.kind(), 200)?;
        Ok(SinkDeliveryReceipt { sink_kind: self.kind().into(), status_code, external_id: None, warning: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_auth::{BearerTokenProvider, DatabaseTokenProvider, PasswordCredential};
    use culprit_notify::{
        AlertCategory, AlertSeverity, AlertTransition, ObservedHttpResponse, RecordedTransport, RedactedAlertEvent,
        ResponseBodyError,
    };
    use std::sync::Arc;

    struct Creds;
    impl CredentialResolver for Creds {
        fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
            Err(Error::invalid("no"))
        }
        fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
            Err(Error::invalid("no"))
        }
        fn validate_password(&self, profile: &str) -> Result<()> {
            (profile == "slack_ops").then_some(()).ok_or_else(|| Error::invalid("missing"))
        }
        fn password(&self, profile: &str) -> Result<PasswordCredential> {
            self.validate_password(profile)?;
            Ok(PasswordCredential { username: "slack".into(), password: "/services/T1/B2/SEC".into() })
        }
    }

    #[tokio::test]
    async fn slack_sink_validates_origin_formats_block_kit_and_dispatches_via_injected_transport() {
        let sink = SlackSink::new();
        let cfg = json!({ "origin": "https://hooks.slack.com", "credential": "slack_ops", "channel": "#db-alerts" });
        sink.validate_config(&cfg, &Creds).unwrap();
        assert!(
            sink.validate_config(&json!({ "origin": "http://hooks.slack.com", "credential": "slack_ops" }), &Creds)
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
            culprit_query: Some("UPDATE dbo.Orders SET Status = ? WHERE Id = ?".into()),
            victim_summary: Some("8 victim sessions blocked".into()),
            developer_action: Some("Commit open transaction.".into()),
            verification: Some("Check blocked sessions.".into()),
            proximity_marks: vec!["deploy v1.2".into()],
            observed_at: "2026-11-25T12:00:00Z".into(),
            deep_link: Some("https://archives.example.com/?resource=orders-prod".into()),
        }
        .sanitized_in(&culprit_portable_roster::builtin_roster());
        let transport = RecordedTransport::default();
        let receipt = sink.deliver(&event, &cfg, &Creds, &transport, &CollectionCancellation::default()).await.unwrap();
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
            r#"shop\'s \"orders\" in \\staging [link](https://example.org) *bold* &lt;!channel&gt;"#
        );
        assert_eq!(sent["blocks"][2]["fields"][0]["text"], "*Resource:*\n`orders-prod`");
        let key = &sent["blocks"][2]["fields"][3];
        assert_eq!(key["type"], "plain_text");
        assert_eq!(key["text"], "Correlation:\nshop`&lt;!channel&gt;");
        assert_eq!(sent["channel"], "#db-alerts");
        assert!(sent["blocks"].as_array().unwrap().len() >= 5);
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
                &Creds,
                &transport,
                &CollectionCancellation::default(),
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
            for failure in [ResponseBodyError::Interrupted, ResponseBodyError::TooLarge] {
                let response =
                    ObservedHttpResponse { status, body: Err(failure), failure: None, throttling: Default::default() };
                let error = deliver_reply(response).await.unwrap_err();
                assert_eq!(error.code, culprit_model::ErrorCode::Internal);
                assert_eq!(error.message, t!("notify.delivery.response_too_large"));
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
        for body_error in [ResponseBodyError::Interrupted, ResponseBodyError::TooLarge] {
            let error = deliver_reply(ObservedHttpResponse {
                status: 429,
                body: Err(body_error),
                failure: Some(throttled),
                throttling: Default::default(),
            })
            .await
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::Internal);
            assert_eq!(error.message, t!("notify.delivery.response_too_large"));
            assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(throttled)));
        }
    }
}
