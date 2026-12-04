//! Posts Adaptive Cards v1.5 to a Microsoft Teams Workflows webhook.
//!
//! Teams destinations support only Workflows webhook URLs following Microsoft's
//! [retirement of Office 365 connectors](https://devblogs.microsoft.com/microsoft365dev/retirement-of-office-365-connectors-within-microsoft-teams/).
//! A 2xx confirms that the flow accepted the request. The flow can continue
//! after it responds, so card delivery has its own outcome.

use async_trait::async_trait;
use culprit_auth::{CredentialResolver, https_origin};
use culprit_model::{Error, Result, t};
use culprit_notify::{
    HttpMethod, MAX_ALERT_RESPONSE_BYTES, NotificationSink, NotificationTransport, OutboundHttpRequest,
    SanitizedAlertEvent, SinkDeliveryReceipt, markdown_text, resolve_secret_endpoint,
};
use culprit_read::cancellation::CollectionCancellation;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Default)]
pub struct TeamsSink;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamsConfig {
    origin: String,
    credential: String,
}

impl TeamsSink {
    pub fn new() -> Self {
        Self
    }

    fn parse_config(config: &Value) -> Result<TeamsConfig> {
        let parsed: TeamsConfig =
            serde_json::from_value(config.clone()).map_err(|_| Error::invalid(t!("notify.config.invalid_sink")))?;
        if https_origin(&parsed.origin).is_none() {
            return Err(Error::invalid(t!("notify.config.invalid_origin")));
        }
        Ok(parsed)
    }

    pub fn format_adaptive_card(event: &SanitizedAlertEvent) -> Value {
        let badge = if event.transition.is_resolution() { "RESOLVED" } else { event.severity.label() };
        let mut facts = vec![
            json!({ "title": "Resource", "value": markdown_text(&event.resource_alias) }),
            json!({ "title": "Category", "value": event.category.slug() }),
            json!({ "title": "Observed", "value": markdown_text(&event.observed_at) }),
            json!({ "title": "Correlation", "value": markdown_text(&event.dedup_key) }),
        ];
        if let Some(env) = &event.environment {
            facts.push(json!({ "title": "Environment", "value": markdown_text(env) }));
        }
        if !event.proximity_marks.is_empty() {
            facts.push(json!({
                "title": "Nearby marks (proximity only)",
                "value": markdown_text(&event.proximity_marks.join(", "))
            }));
        }
        let mut body = vec![
            json!({
                "type": "TextBlock",
                "size": "Large",
                "weight": "Bolder",
                "wrap": true,
                "text": format!("[{}] {}: {}", badge.to_ascii_uppercase(), markdown_text(&event.resource_alias), markdown_text(&event.headline))
            }),
            json!({
                "type": "TextBlock",
                "wrap": true,
                "text": markdown_text(&event.summary)
            }),
            json!({
                "type": "FactSet",
                "facts": facts
            }),
        ];
        if let Some(query) = &event.culprit_query {
            body.push(json!({
                "type": "TextBlock",
                "fontType": "Monospace",
                "wrap": true,
                "text": markdown_text(query)
            }));
        }
        if let Some(action) = &event.developer_action {
            body.push(json!({
                "type": "TextBlock",
                "wrap": true,
                "text": format!("**Fix:** {}", markdown_text(action))
            }));
        }
        let actions: Vec<Value> = event
            .deep_link
            .iter()
            .map(|url| json!({ "type": "Action.OpenUrl", "title": "Inspect in Culprit", "url": url }))
            .collect();

        json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": Value::Null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.5",
                    "body": body,
                    "actions": actions
                }
            }]
        })
    }
}

#[async_trait]
impl NotificationSink for TeamsSink {
    fn kind(&self) -> &'static str {
        "teams"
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
        let payload = Self::format_adaptive_card(event);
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
        // The workflow defaults to 202 and can choose another 2xx with a Response action.
        // https://learn.microsoft.com/en-us/azure/logic-apps/logic-apps-http-endpoint#respond-to-requests
        let status_code = response.delivery_status(self.kind())?;
        Ok(SinkDeliveryReceipt { sink_kind: self.kind().into(), status_code, external_id: None, warning: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_auth::{BearerTokenProvider, DatabaseTokenProvider, PasswordCredential};
    use culprit_notify::{
        AlertCategory, AlertSeverity, AlertTransition, ObservedHttpResponse, OutboundHttpResponse, RecordedTransport,
        RedactedAlertEvent, ResponseBodyError,
    };
    use std::sync::Arc;

    const WORKFLOW_ORIGIN: &str = "https://workflows.example.com";
    const WORKFLOW_TARGET: &str = "/workflows/demo/triggers/manual/paths/invoke?sig=example-signature";

    struct Creds;
    impl CredentialResolver for Creds {
        fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
            Err(Error::invalid("no"))
        }
        fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
            Err(Error::invalid("no"))
        }
        fn validate_password(&self, profile: &str) -> Result<()> {
            (profile == "teams_ops").then_some(()).ok_or_else(|| Error::invalid("missing"))
        }
        fn password(&self, profile: &str) -> Result<PasswordCredential> {
            self.validate_password(profile)?;
            Ok(PasswordCredential { username: "teams".into(), password: WORKFLOW_TARGET.into() })
        }
    }

    #[tokio::test]
    async fn teams_sink_formats_adaptive_card_v1_5_and_pins_https_origin() {
        let sink = TeamsSink::new();
        let cfg = json!({ "origin": WORKFLOW_ORIGIN, "credential": "teams_ops" });
        sink.validate_config(&cfg, &Creds).unwrap();

        let event = RedactedAlertEvent {
            dedup_key: "shop[ops](url)".into(),
            category: AlertCategory::Regression,
            transition: AlertTransition::Triggered,
            severity: AlertSeverity::High,
            engine: Some(culprit_model::EngineId::from_static("mssql")),
            resource_alias: "shop-prod".into(),
            database_name: Some("shop".into()),
            environment: Some("production".into()),
            headline: "Query q12 regressed 3.8x".into(),
            summary: r#"shop's "orders" in \staging [link](https://example.org) *bold* <!channel>"#.into(),
            culprit_query: Some("SELECT * FROM Orders WHERE CustomerId = ?".into()),
            victim_summary: None,
            developer_action: Some("Compare plans 68 and 69.".into()),
            verification: None,
            proximity_marks: vec!["deploy v4.1".into()],
            observed_at: "2026-11-25T12:00:00Z".into(),
            deep_link: Some("https://archives.example.com/?resource=shop-prod".into()),
        }
        .sanitized_in(&culprit_portable_roster::builtin_roster());
        let transport = RecordedTransport::with_replies([Ok(OutboundHttpResponse { status: 202, body: Vec::new() })]);
        let receipt = sink.deliver(&event, &cfg, &Creds, &transport, &CollectionCancellation::default()).await.unwrap();
        assert_eq!(receipt.status_code, 202);
        let calls = transport.calls();
        assert_eq!(calls[0].url.expose_secret(), format!("{WORKFLOW_ORIGIN}{WORKFLOW_TARGET}"));
        let card: Value = serde_json::from_slice(calls[0].body.as_ref().unwrap().expose_secret()).unwrap();
        assert_eq!(
            card["attachments"][0]["content"]["body"][1]["text"],
            r#"shop\\'s \\"orders\\" in \\\\staging \[link\]\(https\://example\.org\) \*bold\* \<\!channel\>"#
        );
        assert_eq!(card["attachments"][0]["content"]["body"][2]["facts"][3]["value"], r"shop\[ops\]\(url\)");
        assert_eq!(card["attachments"][0]["content"]["version"], "1.5");
        assert_eq!(
            card["attachments"][0]["content"]["actions"][0]["url"],
            "https://archives.example.com/?resource=shop-prod"
        );
    }
    async fn deliver_reply(response: ObservedHttpResponse) -> Result<SinkDeliveryReceipt> {
        let config = json!({"origin": WORKFLOW_ORIGIN, "credential": "teams_ops"});
        let event: RedactedAlertEvent = serde_json::from_value(json!({
            "dedup_key": "shop", "category": "incident", "transition": "triggered", "severity": "high",
            "resource_alias": "shop", "headline": "Alert", "summary": "Example incident",
            "observed_at": "2026-11-25T12:00:00Z"
        }))
        .unwrap();
        let transport = RecordedTransport::with_observed_replies([Ok(response)]);
        let result = TeamsSink::new()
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
        for status in [202, 200] {
            for failure in [ResponseBodyError::Interrupted, ResponseBodyError::TooLarge] {
                let response =
                    ObservedHttpResponse { status, body: Err(failure), failure: None, throttling: Default::default() };
                assert_eq!(deliver_reply(response).await.unwrap().status_code, status);
            }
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
                t!("notify.delivery.http_failed", sink = TeamsSink::new().kind(), status = status.to_string())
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
