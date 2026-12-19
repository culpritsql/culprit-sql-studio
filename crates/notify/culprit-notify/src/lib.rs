//! Pure alert deduplication state machine and pluggable outbound notification sink contracts.
//! This crate owns zero network clients, cloud SDKs, database drivers, or warehouse write adapters.

use culprit_model::Secret;
pub mod evaluator;
mod event;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod transport;

use async_trait::async_trait;
use culprit_auth::{CredentialResolver, https_origin};
use culprit_model::{Error, ErrorCode, Result, format, t};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;

pub use evaluator::{
    AlertBatchInput, AlertEvaluationPolicy, AlertEvaluator, AvailabilityAlertInput, FindingAlertInput,
    IncidentAlertInput, RegressionAlertInput,
};
pub use event::{RedactedAlertEvent, SanitizedAlertEvent};
pub use store::{
    DeduplicationState, DeduplicationStore, DurableFileDeduplicationStore, MemoryDeduplicationStore,
    PendingRouteDelivery,
};
pub use transport::{
    HttpMethod, HttpThrottling, NotificationTransport, ObservedHttpResponse, OutboundHttpRequest, OutboundHttpResponse,
    RecordedCall, RecordedTransport, ResponseBodyError,
};

pub const MAX_ALERT_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_ROUTE_NAME_BYTES: usize = 128;
const MAX_QUEUE_TIMESTAMP_BYTES: usize = 64;

fn valid_queue_timestamp(value: &str) -> bool {
    value.len() <= MAX_QUEUE_TIMESTAMP_BYTES
        && value.is_ascii()
        && matches!(value.as_bytes().get(10), Some(b'T' | b't'))
        && chrono::DateTime::parse_from_rfc3339(value).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertCategory {
    Incident,
    HighFinding,
    Regression,
    Deadlock,
    EvidenceAvailability,
}

impl AlertCategory {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Incident => "incident",
            Self::HighFinding => "high-finding",
            Self::Regression => "regression",
            Self::Deadlock => "deadlock",
            Self::EvidenceAvailability => "evidence-availability",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertTransition {
    Triggered,
    Resolved,
    AvailabilityDegraded,
    AvailabilityRecovered,
}

impl AlertTransition {
    pub fn is_resolution(self) -> bool {
        matches!(self, Self::Resolved | Self::AvailabilityRecovered)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    High,
    Critical,
}

impl AlertSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

pub fn sanitize_text(value: &str, max_chars: usize) -> String {
    format::escaped_preview(value.trim(), max_chars).text
}

/// Literal text inside a Markdown paragraph, heading, or Adaptive Card fact.
pub fn markdown_text(value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    for ch in value.chars() {
        // Escape punctuation that can introduce markup, links, mentions, entities, or block-level syntax.
        if r"\`*_[]()<>~|&#@!+-.:={}$".contains(ch) {
            text.push('\\');
        }
        text.push(ch);
    }
    text
}

pub fn validate_deep_link(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = trimmed.strip_prefix("https://")?;
    let host_end = rest.find('/').unwrap_or(rest.len());
    let origin_candidate = &trimmed[..("https://".len() + host_end)];
    https_origin(origin_candidate)?;
    if trimmed.len() <= 512 && !trimmed.chars().any(char::is_control) { Some(trimmed.to_string()) } else { None }
}

/// Deterministic correlation key across PagerDuty, GitHub Issues, Slack, Teams, and webhooks.
pub fn deterministic_dedup_key(category: AlertCategory, parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(category.slug().as_bytes());
    for part in parts {
        hasher.update([0x1f]);
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().take(16).map(|byte| format!("{byte:02x}")).collect();
    format!("culprit:{}:{hex}", category.slug())
}

/// Validate a canonical HTTPS origin paired with a secret webhook path or full HTTPS URL from `SecretStore` /
/// `CredentialResolver`, ensuring the secret target never redirects requests to a different host.
pub fn resolve_secret_endpoint(configured_origin: &str, secret_target: &Secret) -> Result<Secret> {
    let canonical =
        https_origin(configured_origin).ok_or_else(|| Error::invalid(t!("notify.config.invalid_origin")))?;
    let target = secret_target.expose_secret().trim();
    if target.is_empty() || target.len() > 2048 || target.chars().any(char::is_control) {
        return Err(Error::new(ErrorCode::AuthFailed, t!("notify.delivery.invalid_secret_target")));
    }
    if target.starts_with('/') {
        if target.starts_with("//") || target.contains("..") {
            return Err(Error::new(ErrorCode::AuthFailed, t!("notify.delivery.invalid_secret_target")));
        }
        return Ok(format!("{canonical}{target}").into());
    }
    let Some(rest) = target.strip_prefix("https://") else {
        return Err(Error::new(ErrorCode::AuthFailed, t!("notify.delivery.invalid_secret_target")));
    };
    let slash =
        rest.find('/').ok_or_else(|| Error::new(ErrorCode::AuthFailed, t!("notify.delivery.invalid_secret_target")))?;
    let target_origin = https_origin(&target[..("https://".len() + slash)])
        .ok_or_else(|| Error::new(ErrorCode::AuthFailed, t!("notify.delivery.invalid_secret_target")))?;
    let path = &rest[slash..];
    if target_origin != canonical || path.starts_with("//") || path.contains("..") {
        return Err(Error::new(ErrorCode::AuthFailed, t!("notify.delivery.invalid_secret_target")));
    }
    Ok(format!("{canonical}{path}").into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkDeliveryReceipt {
    pub sink_kind: String,
    pub status_code: u16,
    pub external_id: Option<String>,
    /// Operator action needed after a successful delivery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Static registration entry exported by a notification sink adapter crate.
#[derive(Clone, Copy)]
pub struct SinkRegistration {
    pub kind: &'static str,
    pub build: fn() -> Arc<dyn NotificationSink>,
}

impl SinkRegistration {
    pub const fn new(kind: &'static str, build: fn() -> Arc<dyn NotificationSink>) -> Self {
        Self { kind, build }
    }
}

/// HTTP acknowledgement status rule for JSON webhook sinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookAcknowledgement {
    /// Require the destination's single documented acknowledgement status (for example HTTP 200).
    Exact(u16),
    /// Accept any 2xx acknowledgement status.
    Any2xx,
}

/// Resolve a secret webhook target pinned to `configured_origin`, serialize `payload` as JSON,
/// POST it through `transport`, and validate the destination's documented acknowledgement status.
#[allow(clippy::too_many_arguments)]
pub async fn deliver_webhook_json(
    sink_kind: &'static str,
    configured_origin: &str,
    credential_profile: &str,
    payload: &serde_json::Value,
    acknowledgement: WebhookAcknowledgement,
    credentials: &dyn CredentialResolver,
    transport: &dyn NotificationTransport,
    cancellation: &CancellationToken,
) -> Result<SinkDeliveryReceipt> {
    let secret = credentials.secret(credential_profile)?;
    let url = resolve_secret_endpoint(configured_origin, &secret)?;
    let body = serde_json::to_vec(payload).map_err(|_| Error::internal(t!("notify.delivery.encode_failed")))?;
    let response = transport
        .send_http_observed(
            OutboundHttpRequest {
                method: HttpMethod::Post,
                url,
                headers: vec![("Content-Type", "application/json".into())],
                body: Some(Secret::new(body)),
                max_response_bytes: MAX_ALERT_RESPONSE_BYTES,
            },
            cancellation,
        )
        .await?;
    let status_code = match acknowledgement {
        WebhookAcknowledgement::Exact(status) => response.delivery_status_for_acknowledgement(sink_kind, status)?,
        WebhookAcknowledgement::Any2xx => response.delivery_status(sink_kind)?,
    };
    Ok(SinkDeliveryReceipt { sink_kind: sink_kind.into(), status_code, external_id: None, warning: None })
}

#[async_trait]
pub trait NotificationSink: Send + Sync {
    /// Stable adapter identifier, e.g. `"slack"`, `"teams"`, `"pagerduty"`, `"webhook"`, `"github-issues"`.
    fn kind(&self) -> &'static str;

    /// Offline configuration validation (`culprit collect notify validate`).
    /// Verifies HTTPS origins and schema fields without reading secret values or opening sockets.
    fn validate_config(&self, config: &serde_json::Value, credentials: &dyn CredentialResolver) -> Result<()>;

    /// Format `SanitizedAlertEvent` and dispatch through the host-injected transport.
    async fn deliver(
        &self,
        event: &SanitizedAlertEvent,
        config: &serde_json::Value,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<SinkDeliveryReceipt>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationRoute {
    pub name: String,
    pub sink: String,
    pub categories: BTreeSet<AlertCategory>,
    #[serde(default = "default_min_severity")]
    pub min_severity: AlertSeverity,
    #[serde(default = "default_send_resolutions")]
    pub send_resolutions: bool,
    pub settings: serde_json::Value,
}

fn default_min_severity() -> AlertSeverity {
    AlertSeverity::Warning
}

fn default_send_resolutions() -> bool {
    true
}

fn valid_route_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ROUTE_NAME_BYTES
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl NotificationRoute {
    pub fn matches(&self, event: &SanitizedAlertEvent) -> bool {
        if !self.categories.contains(&event.category) {
            return false;
        }
        if event.transition.is_resolution() {
            return self.send_resolutions;
        }
        event.severity >= self.min_severity
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDeliveryOutcome {
    pub route: String,
    pub sink: String,
    pub dedup_key: String,
    pub transition: AlertTransition,
    pub status_code: u16,
    pub external_id: Option<String>,
    /// Operator action needed after a successful delivery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Pluggable sink registry (`Notifier::new().with_sink(...)`). External embedders register custom channels
/// without modifying the evaluator or built-in adapters.
#[derive(Default, Clone)]
pub struct Notifier {
    sinks: BTreeMap<String, Arc<dyn NotificationSink>>,
}

#[derive(Debug)]
pub struct DispatchBatchResult {
    pub deliveries: Vec<RouteDeliveryOutcome>,
    pub failures: Vec<(String, Error)>,
}

/// Keep every message in the journal until its sink acknowledges it. Apply acknowledgements in one pass on
/// normal completion or future drop, together with the opening history required to deliver a later recovery.
struct PendingDispatch<'a> {
    state: &'a mut DeduplicationState,
    acknowledged: Vec<bool>,
}

impl<'a> PendingDispatch<'a> {
    fn new(state: &'a mut DeduplicationState) -> Self {
        Self { acknowledged: vec![false; state.pending_deliveries.len()], state }
    }
}

impl Drop for PendingDispatch<'_> {
    fn drop(&mut self) {
        let mut openings = BTreeMap::<_, BTreeSet<_>>::new();
        let mut acknowledged = self.acknowledged.iter();
        self.state.pending_deliveries.retain(|item| {
            if acknowledged.next() != Some(&true) {
                return true;
            }
            if item.is_current_opening() {
                openings.entry(item.event.category).or_default().insert(item.event.dedup_key.clone());
            }
            false
        });
        self.state.record_delivered(&openings);
    }
}

/// Operator notices from the journal and from deliveries that have already succeeded.
#[derive(Default)]
pub struct DeliveryWarnings(Vec<String>);

impl DeliveryWarnings {
    pub fn with_notice(notice: Option<String>) -> Self {
        Self(notice.into_iter().collect())
    }

    pub fn finish<T>(self, result: Result<T>) -> Result<(T, Option<String>)> {
        if self.0.is_empty() {
            return result.map(|value| (value, None));
        }
        let warning = self.0.join("\n");
        match result {
            Ok(value) => Ok((value, Some(warning))),
            Err(error) => {
                let hint = error.hint.as_ref().map_or_else(|| warning.clone(), |hint| format!("{hint}\n{warning}"));
                Err(error.with_hint(hint))
            }
        }
    }
}

impl DispatchBatchResult {
    pub fn into_deliveries(self, warnings: &mut DeliveryWarnings) -> Result<Vec<RouteDeliveryOutcome>> {
        warnings.0.extend(self.deliveries.iter().filter_map(|delivery| delivery.warning.clone()));
        match self.failures.into_iter().next() {
            Some((_, error)) => Err(error),
            None => Ok(self.deliveries),
        }
    }
}

impl Notifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_sink(mut self, sink: Arc<dyn NotificationSink>) -> Self {
        self.sinks.insert(sink.kind().to_string(), sink);
        self
    }

    pub fn with_registration(self, registration: SinkRegistration) -> Self {
        let sink = (registration.build)();
        debug_assert_eq!(sink.kind(), registration.kind);
        self.with_sink(sink)
    }

    pub fn with_registrations(mut self, registrations: &[SinkRegistration]) -> Self {
        for &registration in registrations {
            self = self.with_registration(registration);
        }
        self
    }

    pub fn sink(&self, kind: &str) -> Result<&dyn NotificationSink> {
        self.sinks
            .get(kind)
            .map(Arc::as_ref)
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("notify.sink.unsupported", kind = kind)))
    }

    pub fn sink_kinds(&self) -> Vec<&str> {
        self.sinks.keys().map(String::as_str).collect()
    }

    pub fn validate_routes(&self, routes: &[NotificationRoute], credentials: &dyn CredentialResolver) -> Result<()> {
        if routes.is_empty() || routes.len() > 64 {
            return Err(Error::invalid(t!("notify.config.invalid_routes")));
        }
        let mut names = BTreeSet::new();
        for route in routes {
            if !valid_route_name(&route.name) || !names.insert(route.name.as_str()) || route.categories.is_empty() {
                return Err(Error::invalid(t!("notify.config.invalid_routes")));
            }
            let sink = self.sink(&route.sink)?;
            sink.validate_config(&route.settings, credentials)?;
        }
        Ok(())
    }

    /// Queue sanitized events per matching route inside `state.pending_deliveries` so independent routes can retry
    /// failed deliveries without re-alerting routes that already succeeded.
    pub fn enqueue_events(
        &self,
        events: &[SanitizedAlertEvent],
        routes: &[NotificationRoute],
        queued_at: &str,
        state: &mut DeduplicationState,
    ) -> Result<()> {
        if !valid_queue_timestamp(queued_at) {
            return Err(Error::invalid(t!(
                "notify.config.invalid_queue_timestamp",
                limit = format::bytes(MAX_QUEUE_TIMESTAMP_BYTES as f64)
            )));
        }
        let active_routes: BTreeSet<&str> = routes.iter().map(|r| r.name.as_str()).collect();
        state.pending_deliveries.retain(|p| active_routes.contains(p.route.as_str()));

        let last_recovery = state.mark_closed_openings(events);
        for (index, event) in events.iter().enumerate() {
            let opening_ended = event.opens_tracked_lifecycle()
                && last_recovery.get(event.dedup_key.as_str()).is_some_and(|last| index < *last);
            for route in routes.iter().filter(|route| route.matches(event)) {
                state.pending_deliveries.push(PendingRouteDelivery {
                    opening_ended,
                    route: route.name.clone(),
                    queued_at: queued_at.to_owned(),
                    event: event.clone(),
                });
            }
        }
        Ok(())
    }

    /// Attempt every pending route delivery independently while preserving per-route FIFO ordering.
    /// Succeeded deliveries are removed from `state.pending_deliveries`; failed deliveries remain queued for retry.
    pub async fn dispatch_pending(
        &self,
        state: &mut DeduplicationState,
        routes: &[NotificationRoute],
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> DispatchBatchResult {
        let route_by_name: BTreeMap<&str, &NotificationRoute> =
            routes.iter().map(|route| (route.name.as_str(), route)).collect();
        state.pending_deliveries.retain(|item| route_by_name.contains_key(item.route.as_str()));
        let mut pending = PendingDispatch::new(state);
        let mut deliveries = Vec::new();
        let mut failures = Vec::new();
        let mut failed_routes = BTreeSet::new();

        for (acknowledged, item) in pending.acknowledged.iter_mut().zip(&pending.state.pending_deliveries) {
            let route = route_by_name[item.route.as_str()];
            if cancellation.is_cancelled() {
                if failures.is_empty() {
                    failures.push((route.name.clone(), culprit_model::error_detail::CollectionStop::Cancelled.error()));
                }
                break;
            }
            if failed_routes.contains(route.name.as_str()) {
                // Keep later transitions for an already-failing route behind the earlier failed transition.
                continue;
            }
            let result = match self.sink(&route.sink) {
                Ok(sink) => sink.deliver(&item.event, &route.settings, credentials, transport, cancellation).await,
                Err(err) => Err(err),
            };
            match result {
                Ok(receipt) => {
                    *acknowledged = true;
                    deliveries.push(RouteDeliveryOutcome {
                        route: route.name.clone(),
                        sink: receipt.sink_kind,
                        dedup_key: item.event.dedup_key.clone(),
                        transition: item.event.transition,
                        status_code: receipt.status_code,
                        external_id: receipt.external_id,
                        warning: receipt.warning,
                    });
                }
                Err(err) => {
                    failed_routes.insert(route.name.clone());
                    failures.push((route.name.clone(), err));
                }
            }
        }
        DispatchBatchResult { deliveries, failures }
    }

    pub async fn dispatch(
        &self,
        events: &[SanitizedAlertEvent],
        routes: &[NotificationRoute],
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<Vec<RouteDeliveryOutcome>> {
        let mut state = DeduplicationState::default();
        let queued_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        self.enqueue_events(events, routes, &queued_at, &mut state)?;
        let batch = self.dispatch_pending(&mut state, routes, credentials, transport, cancellation).await;
        let mut warnings = DeliveryWarnings::default();
        let deliveries = batch.into_deliveries(&mut warnings);
        warnings.finish(deliveries).map(|(deliveries, _)| deliveries)
    }
}

#[cfg(test)]
mod tests;
