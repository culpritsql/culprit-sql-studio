//! PagerDuty Events API v2 adapter implementing `NotificationSink` (`trigger` + auto-`resolve` via `dedup_key`).

use async_trait::async_trait;
use culprit_auth::{CredentialResolver, https_origin};
use culprit_model::{Error, Result, t};
use culprit_notify::{
    AlertSeverity, AlertedStatement, HttpMethod, MAX_ALERT_RESPONSE_BYTES, NotificationSink, NotificationTransport,
    OutboundHttpRequest, SanitizedAlertEvent, SinkDeliveryReceipt, SinkRegistration,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const SINK_KIND: &str = "pagerduty";

pub const REGISTRATION: SinkRegistration = SinkRegistration::new(SINK_KIND, || Arc::new(PagerDutySink::new()));

#[derive(Default)]
pub struct PagerDutySink;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PagerDutyConfig {
    #[serde(default = "default_origin")]
    origin: String,
    routing_key_credential: String,
}

fn default_origin() -> String {
    "https://events.pagerduty.com".into()
}

impl PagerDutySink {
    pub fn new() -> Self {
        Self
    }

    fn parse_config(config: &Value) -> Result<(String, String)> {
        let parsed: PagerDutyConfig =
            serde_json::from_value(config.clone()).map_err(|_| Error::invalid(t!("notify.config.invalid_sink")))?;
        let canonical =
            https_origin(&parsed.origin).ok_or_else(|| Error::invalid(t!("notify.config.invalid_origin")))?;
        Ok((canonical, parsed.routing_key_credential))
    }

    fn pd_severity(severity: AlertSeverity) -> &'static str {
        match severity {
            AlertSeverity::Critical => "critical",
            AlertSeverity::High => "error",
            AlertSeverity::Warning => "warning",
            AlertSeverity::Info => "info",
        }
    }
}

#[async_trait]
impl NotificationSink for PagerDutySink {
    fn kind(&self) -> &'static str {
        SINK_KIND
    }

    fn validate_config(&self, config: &Value, credentials: &dyn CredentialResolver) -> Result<()> {
        let (_, routing_cred) = Self::parse_config(config)?;
        credentials.validate_secret(&routing_cred)
    }

    async fn deliver(
        &self,
        event: &SanitizedAlertEvent,
        config: &Value,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<SinkDeliveryReceipt> {
        let (origin, routing_cred) = Self::parse_config(config)?;
        let routing_key = credentials.secret(&routing_cred)?;
        let action = if event.transition.is_resolution() { "resolve" } else { "trigger" };
        let links: Vec<Value> = event
            .deep_link
            .iter()
            .map(|href| json!({ "href": href, "text": t!("notify.event.inspect_action") }))
            .collect();

        let body_value = json!({
            "routing_key": routing_key.expose_secret(),
            "event_action": action,
            "dedup_key": event.dedup_key,
            "links": links,
            "payload": {
                "summary": format!("{}: {}", event.resource_alias, event.headline),
                "timestamp": event.observed_at,
                "source": event.resource_alias,
                "severity": Self::pd_severity(event.severity),
                "component": event.database_name.as_deref().unwrap_or(&event.resource_alias),
                "class": event.category.slug(),
                "custom_details": {
                    "summary": event.summary,
                    "environment": event.environment,
                    "statement": event.statement,
                    "statement_role": event.statement.as_ref().map(AlertedStatement::label),
                    "victim_summary": event.victim_summary,
                    "developer_action": event.developer_action,
                    "verification": event.verification,
                    "proximity_marks": event.proximity_marks,
                }
            }
        });
        let body = culprit_model::Secret::new(
            serde_json::to_vec(&body_value).map_err(|_| Error::internal(t!("notify.delivery.encode_failed")))?,
        );
        let endpoint = format!("{origin}/v2/enqueue");
        let response = transport
            .send_http_observed(
                OutboundHttpRequest {
                    method: HttpMethod::Post,
                    url: endpoint.into(),
                    headers: vec![("Content-Type", "application/json".into())],
                    body: Some(body),
                    max_response_bytes: MAX_ALERT_RESPONSE_BYTES,
                },
                cancellation,
            )
            .await?;
        // Events API v2 acknowledges with 202. Its rejection statuses include 400, 429, and 5xx.
        // https://docs.pagerduty.com/developer/events-api-v2-overview#response-codes--retry-logic
        let status_code = response.delivery_status_for_acknowledgement(self.kind(), 202)?;
        Ok(SinkDeliveryReceipt {
            sink_kind: self.kind().into(),
            status_code,
            external_id: Some(event.dedup_key.clone()),
            warning: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::PagerDutySink;
    use culprit_model::{Result, t};
    use culprit_notify::{
        AlertCategory, AlertSeverity, AlertTransition, NotificationSink, ObservedHttpResponse, OutboundHttpResponse,
        RecordedTransport, RedactedAlertEvent, ResponseBodyError, SinkDeliveryReceipt,
        test_support::StaticSecretCredentials,
    };
    use serde_json::{Value, json};
    use tokio_util::sync::CancellationToken;

    fn creds() -> StaticSecretCredentials {
        StaticSecretCredentials::single("pd_routing", "rk-secret-123")
    }

    #[tokio::test]
    async fn pagerduty_sink_triggers_and_auto_resolves_using_the_same_dedup_key() {
        let sink = PagerDutySink::new();
        let cfg = json!({ "routing_key_credential": "pd_routing" });
        sink.validate_config(&cfg, &creds()).unwrap();

        let event = |transition, severity| {
            RedactedAlertEvent {
                dedup_key: "culprit:incident:ep99".into(),
                category: AlertCategory::Incident,
                transition,
                severity,
                engine: Some(culprit_model::EngineId::from_static("mssql")),
                resource_alias: "payments-prod".into(),
                database_name: Some("payments".into()),
                environment: Some("production".into()),
                headline: "THREADPOOL worker starvation".into(),
                summary: r#"shop's "orders" in \staging [link](https://example.org) *bold* <!channel>"#.into(),
                statement: None,
                course: None,
                victim_summary: Some("24 requests waiting".into()),
                developer_action: Some("Resolve head blocker.".into()),
                verification: None,
                proximity_marks: Vec::new(),
                observed_at: "2026-11-25T12:00:00Z".into(),
                deep_link: None,
            }
            .sanitized_in(&culprit_portable_roster::builtin_roster())
        };
        let accepted = OutboundHttpResponse {
            status: 202,
            body: br#"{"status":"success","dedup_key":"culprit:incident:ep99"}"#.to_vec(),
        };
        let transport = RecordedTransport::with_replies([Ok(accepted.clone()), Ok(accepted)]);
        let triggered = event(AlertTransition::Triggered, AlertSeverity::Critical);
        let r1 = sink.deliver(&triggered, &cfg, &creds(), &transport, &CancellationToken::new()).await.unwrap();
        assert_eq!(r1.status_code, 202);
        assert_eq!(r1.external_id.as_deref(), Some("culprit:incident:d9632bd7613666f58ec3a9cee833a2c0"));

        let resolved = event(AlertTransition::Resolved, AlertSeverity::Info);
        let _ = sink.deliver(&resolved, &cfg, &creds(), &transport, &CancellationToken::new()).await.unwrap();

        let calls = transport.calls();
        assert_eq!(calls.len(), 2);
        let trigger_json: Value = serde_json::from_slice(calls[0].body.as_ref().unwrap().expose_secret()).unwrap();
        let resolve_json: Value = serde_json::from_slice(calls[1].body.as_ref().unwrap().expose_secret()).unwrap();
        assert_eq!(
            trigger_json["payload"]["custom_details"]["summary"],
            "Open the saved observation in Culprit to review the evidence and next steps."
        );
        assert!(!trigger_json["payload"]["custom_details"]["summary"].as_str().unwrap().contains("channel"));
        assert_eq!(trigger_json["event_action"], "trigger");
        assert_eq!(resolve_json["event_action"], "resolve");
        assert_eq!(trigger_json["dedup_key"], triggered.dedup_key);
        assert_eq!(trigger_json["dedup_key"], resolve_json["dedup_key"]);
    }
    async fn deliver_reply(response: ObservedHttpResponse) -> Result<SinkDeliveryReceipt> {
        let config = json!({"routing_key_credential": "pd_routing"});
        let event: RedactedAlertEvent = serde_json::from_value(json!({
            "dedup_key": "shop", "category": "incident", "transition": "triggered", "severity": "high",
            "resource_alias": "shop", "headline": "Alert", "summary": "Example incident",
            "observed_at": "2026-11-25T12:00:00Z"
        }))
        .unwrap();
        let transport = RecordedTransport::with_observed_replies([Ok(response)]);
        let result = PagerDutySink::new()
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
                ObservedHttpResponse { status: 202, body: Err(failure), failure: None, throttling: Default::default() };
            assert_eq!(deliver_reply(response).await.unwrap().status_code, 202);
        }
    }

    #[tokio::test]
    async fn undocumented_success_status_is_rejected_with_or_without_a_body() {
        use culprit_model::error::{FailureClass, HttpFailure};

        for status in [200, 204] {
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
                t!("notify.delivery.http_failed", sink = PagerDutySink::new().kind(), status = status.to_string())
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
