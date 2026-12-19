//! Host notification composition: bounded HTTPS transport, named credential profiles, and pluggable sink registration.

use async_trait::async_trait;
use culprit_auth::{ConfiguredCredentials, CredentialProfile, CredentialResolver, https_origin};
use culprit_model::{
    error::{Error, ErrorCode, HttpFailure, Result},
    error_detail::CollectionStop,
    t,
};
use culprit_notify::{
    AlertBatchInput, AlertEvaluationPolicy, AlertEvaluator, DeduplicationStore, DeliveryWarnings,
    DurableFileDeduplicationStore, HttpMethod, NotificationRoute, NotificationSink, NotificationTransport, Notifier,
    ObservedHttpResponse, OutboundHttpRequest, OutboundHttpResponse, RouteDeliveryOutcome, SanitizedAlertEvent,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const NOTIFY_CONFIG_MAX_BYTES: u64 = 4 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
static NOTIFY_HTTP_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

async fn http_permit<'a>(
    permits: &'a tokio::sync::Semaphore,
    cancellation: &CancellationToken,
) -> Result<tokio::sync::SemaphorePermit<'a>> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(CollectionStop::Cancelled.error()),
        permit = permits.acquire() => permit.map_err(|_| Error::internal(t!("engine.http.readers_unavailable"))),
    }
}

fn http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        culprit_http::HttpClientOptions::direct(HTTP_TIMEOUT)
            .proxy(culprit_http::ProxyPolicy::Ambient)
            .user_agent(concat!("culprit-notify/", env!("CARGO_PKG_VERSION")))
            .build()
    })
}

/// Bounded, redirect-disabled HTTPS-only transport injected into pluggable `NotificationSink` adapters.
#[derive(Default, Clone)]
pub struct EngineNotificationTransport;

#[async_trait]
impl NotificationTransport for EngineNotificationTransport {
    async fn send_http(
        &self,
        request: OutboundHttpRequest<'_>,
        cancellation: &CancellationToken,
    ) -> Result<OutboundHttpResponse> {
        self.send_http_observed(request, cancellation).await?.into_complete()
    }

    async fn send_http_observed(
        &self,
        request: OutboundHttpRequest<'_>,
        cancellation: &CancellationToken,
    ) -> Result<ObservedHttpResponse> {
        if cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        let Some(rest) = request.url.expose_secret().strip_prefix("https://") else {
            return Err(Error::invalid(t!("notify.config.invalid_origin")));
        };
        let host_end = rest.find('/').unwrap_or(rest.len());
        if https_origin(&request.url.expose_secret()[..("https://".len() + host_end)]).is_none() {
            return Err(Error::invalid(t!("notify.config.invalid_origin")));
        }

        let method = request.method;
        let url = request.url;
        let headers: Vec<(String, culprit_model::Secret)> =
            request.headers.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let body_bytes = request.body;
        let max_bytes = request.max_response_bytes;

        let permit = http_permit(&NOTIFY_HTTP_PERMITS, cancellation).await?;
        let cancel_clone = cancellation.clone();
        let language = culprit_model::i18n::LanguageContext::current();
        tokio::task::spawn_blocking(move || {
            language.run(move || {
                let _permit = permit;
                if cancel_clone.is_cancelled() {
                    return Err(CollectionStop::Cancelled.error());
                }
                let mut response = match method {
                    HttpMethod::Get => {
                        let mut req = http_agent().get(url.expose_secret());
                        for (k, v) in &headers {
                            req = req.header(k, v.expose_secret());
                        }
                        req.call()
                    }
                    HttpMethod::Post => {
                        let mut req = http_agent().post(url.expose_secret());
                        for (k, v) in &headers {
                            req = req.header(k, v.expose_secret());
                        }
                        req.send(body_bytes.as_ref().map(|b| b.expose_secret()).unwrap_or(&[]))
                    }
                    HttpMethod::Patch => {
                        let mut req = http_agent().patch(url.expose_secret());
                        for (k, v) in &headers {
                            req = req.header(k, v.expose_secret());
                        }
                        req.send(body_bytes.as_ref().map(|b| b.expose_secret()).unwrap_or(&[]))
                    }
                }
                .map_err(|_| Error::new(ErrorCode::ConnectionFailed, t!("notify.delivery.transport_failed")))?;

                Ok(observe_notification_response(&mut response, max_bytes, chrono::Utc::now()))
            })
        })
        .await
        .map_err(|_| Error::internal(t!("engine.http.reader_stopped")))?
    }
}

fn observe_notification_response(
    response: &mut ureq::http::Response<ureq::Body>,
    max_bytes: usize,
    received_at: chrono::DateTime<chrono::Utc>,
) -> ObservedHttpResponse {
    let status = response.status().as_u16();
    let retry_after = response.headers().get("Retry-After").and_then(|value| value.to_str().ok());
    let failure = HttpFailure::classify(status, retry_after, received_at);
    let throttling = if status == 403 {
        observe_throttling(response.headers(), retry_after, received_at)
    } else {
        culprit_notify::HttpThrottling::default()
    };
    let mut observed = ObservedHttpResponse::read(status, response.body_mut().as_reader(), max_bytes);
    observed.failure = Some(failure);
    observed.throttling = throttling;
    observed
}

fn observe_throttling(
    headers: &ureq::http::HeaderMap,
    retry_after: Option<&str>,
    received_at: chrono::DateTime<chrono::Utc>,
) -> culprit_notify::HttpThrottling {
    let exhausted_reset_seconds = if headers.get("X-RateLimit-Remaining").is_some_and(|value| value == "0") {
        headers
            .get("X-RateLimit-Reset")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<i64>().ok())
            // A reset must be a positive, representable Unix timestamp. It may have already elapsed.
            .filter(|seconds| *seconds > 0)
            .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
            .map(|reset| HttpFailure::retry_delay_until(reset, received_at))
    } else {
        None
    };
    culprit_notify::HttpThrottling::new(
        retry_after.and_then(|value| HttpFailure::parse_retry_after(value, received_at)),
        exhausted_reset_seconds,
    )
}

/// Built-in notification sink registrations enabled by this host's Cargo features.
const BUILTIN_SINKS: &[culprit_notify::SinkRegistration] = &[
    #[cfg(feature = "notify-slack")]
    culprit_notify_slack::REGISTRATION,
    #[cfg(feature = "notify-teams")]
    culprit_notify_teams::REGISTRATION,
    #[cfg(feature = "notify-pagerduty")]
    culprit_notify_pagerduty::REGISTRATION,
    #[cfg(feature = "notify-webhook")]
    culprit_notify_webhook::REGISTRATION,
    #[cfg(feature = "notify-github")]
    culprit_notify_github::REGISTRATION,
];

/// Construct a `Notifier` pre-populated with all compiled built-in sink adapters.
/// Embedders can register additional custom sinks via `.with_sink(Arc::new(MySink))`.
pub fn builtin_notifier() -> Notifier {
    Notifier::new().with_registrations(BUILTIN_SINKS)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifierConfig {
    pub state: PathBuf,
    #[serde(default)]
    pub policy: AlertEvaluationPolicy,
    pub credentials: BTreeMap<String, CredentialProfile>,
    pub routes: Vec<NotificationRoute>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NotifyRunReport {
    pub events_emitted: usize,
    pub deliveries: Vec<RouteDeliveryOutcome>,
    pub events: Vec<SanitizedAlertEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

pub struct NotifyRunOptions<'a> {
    pub dry_run: bool,
    pub roster: Arc<culprit_model::Roster>,
    /// Write the pre-replacement notice and return whether to include a copy in the report or error.
    pub announce_discard: &'a (dyn Fn(&str) -> io::Result<bool> + Sync),
}

impl NotifyRunOptions<'_> {
    pub fn new(dry_run: bool, roster: Arc<culprit_model::Roster>) -> Self {
        Self { dry_run, roster, announce_discard: &|notice| writeln!(io::stderr().lock(), "{notice}").map(|()| true) }
    }
}

impl NotifierConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = culprit_admission::durable_fs::read_regular_bounded(path, NOTIFY_CONFIG_MAX_BYTES)
            .map_err(|_| Error::invalid(t!("notify.config.invalid_file")))?;
        let cfg: Self = serde_json::from_slice(&bytes).map_err(|_| Error::invalid(t!("notify.config.invalid_file")))?;
        cfg.validate_with(&builtin_notifier())?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with(&builtin_notifier())
    }

    pub fn validate_with(&self, notifier: &Notifier) -> Result<()> {
        if !self.state.is_absolute()
            || self.state.components().any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(Error::invalid(t!("notify.config.invalid_state_path")));
        }
        self.policy.validate()?;
        let resolver =
            ConfiguredCredentials::with_providers(&self.credentials, &crate::credentials::profile_registry())?;
        notifier.validate_routes(&self.routes, &resolver)
    }

    pub async fn evaluate_and_deliver<'a>(
        &self,
        batch: &AlertBatchInput,
        options: NotifyRunOptions<'a>,
        cancellation: &CancellationToken,
    ) -> Result<NotifyRunReport> {
        self.evaluate_with(batch, options, &builtin_notifier(), &EngineNotificationTransport, cancellation).await
    }

    pub async fn evaluate_with<'a>(
        &self,
        batch: &AlertBatchInput,
        options: NotifyRunOptions<'a>,
        notifier: &Notifier,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<NotifyRunReport> {
        self.validate_with(notifier)?;
        let resolver =
            ConfiguredCredentials::with_providers(&self.credentials, &crate::credentials::profile_registry())?;
        self.evaluate_with_credentials(batch, options, notifier, &resolver, transport, cancellation).await
    }

    pub async fn evaluate_with_credentials<'a>(
        &self,
        batch: &AlertBatchInput,
        options: NotifyRunOptions<'a>,
        notifier: &Notifier,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<NotifyRunReport> {
        notifier.validate_routes(&self.routes, credentials)?;
        let evaluator = AlertEvaluator::new_in(self.policy.clone(), options.roster.clone())?;
        let validated = batch.validate_history_keys()?;
        let store =
            (!options.dry_run).then(|| DurableFileDeduplicationStore::open(&self.state, &evaluator)).transpose()?;
        let loaded = match &store {
            Some(store) => store.load()?,
            None => DurableFileDeduplicationStore::read_snapshot(&self.state, &evaluator)?,
        };
        let preserve = |error: Error| {
            if loaded.requires_replacement { error.with_hint(t!("notify.store.preserved")) } else { error }
        };
        let (events, mut state) =
            evaluator.evaluate_for_routes(validated, loaded.state, notifier, &self.routes).map_err(preserve)?;
        let mut report =
            NotifyRunReport { events_emitted: events.len(), deliveries: Vec::new(), events, warning: None };
        let Some(store) = store else {
            state.validate_for_save().map_err(preserve)?;
            return Ok(report);
        };

        let notice = store.commit_update(&state, loaded.requires_replacement, options.announce_discard)?;
        if state.pending_deliveries.is_empty() {
            report.warning = notice;
            return Ok(report);
        }
        let mut warnings = DeliveryWarnings::with_notice(notice);
        let dispatched =
            notifier.dispatch_pending(&mut state, &self.routes, credentials, transport, cancellation).await;
        let deliveries = dispatched.into_deliveries(&mut warnings);
        // Publish the remaining outbox before surfacing a route failure.
        (report.deliveries, report.warning) = warnings.finish(store.save(&state).and(deliveries))?;
        Ok(report)
    }
}

pub fn register_sink(notifier: Notifier, sink: Arc<dyn NotificationSink>) -> Notifier {
    notifier.with_sink(sink)
}

#[cfg(test)]
#[test]
fn built_in_kinds_match_catalog() {
    let expected: &[&str] = &[
        #[cfg(feature = "notify-github")]
        "github-issues",
        #[cfg(feature = "notify-pagerduty")]
        "pagerduty",
        #[cfg(feature = "notify-slack")]
        "slack",
        #[cfg(feature = "notify-teams")]
        "teams",
        #[cfg(feature = "notify-webhook")]
        "webhook",
    ];
    let mut kinds: Vec<_> = BUILTIN_SINKS.iter().map(|entry| entry.kind).collect();
    let count = kinds.len();
    kinds.sort_unstable();
    kinds.dedup();
    assert_eq!(kinds.len(), count, "built-in notification sink kinds must be unique");
    assert_eq!(kinds, expected);
    for entry in BUILTIN_SINKS {
        assert_eq!((entry.build)().kind(), entry.kind);
    }
    let notifier = builtin_notifier();
    assert_eq!(notifier.sink_kinds(), expected);
    for kind in expected {
        assert_eq!(notifier.sink(kind).unwrap().kind(), *kind);
    }
    assert!(notifier.sink("unregistered-sink").is_err());
}

#[cfg(all(test, feature = "notify-webhook"))]
mod tests;

#[cfg(test)]
#[test]
fn notification_headers_retain_typed_retry_delay_even_when_the_body_is_too_large() {
    let mut response = ureq::http::Response::builder()
        .status(429)
        .header("Retry-After", "23")
        .body(ureq::Body::builder().data(b"private body".to_vec()))
        .unwrap();
    let observed = observe_notification_response(&mut response, 3, chrono::Utc::now());
    assert_eq!(observed.http_failure(), HttpFailure::Throttled { retry_after_seconds: Some(23) });
    assert_eq!(observed.body, Err(culprit_notify::ResponseBodyError::TooLarge));
}

#[cfg(test)]
#[test]
fn forbidden_header_observations_keep_the_generic_class_and_bound_the_rate_limit() {
    let now = "1994-11-06T08:49:30.500Z".parse().unwrap();
    let epoch_header =
        |timestamp: &str| timestamp.parse::<chrono::DateTime<chrono::Utc>>().unwrap().timestamp().to_string();
    let reset = epoch_header("1994-11-06T08:49:37Z");
    let passed_reset = epoch_header("1994-11-06T08:49:20Z");
    let later = epoch_header("1994-11-09T08:49:37Z");
    for (remaining, reset, retry_after, expected_retry, expected_reset) in [
        (None, None, None, None, None),
        (Some("0"), None, None, None, None),
        (None, Some(reset.as_str()), None, None, None),
        (Some("1"), Some(reset.as_str()), None, None, None),
        (Some("00"), Some(reset.as_str()), None, None, None),
        (Some("bad-remaining"), Some(reset.as_str()), None, None, None),
        (Some("0"), Some("bad-reset"), None, None, None),
        (Some("0"), Some("9223372036854775808"), None, None, None),
        (Some("0"), Some("9223372036854775807"), None, None, None),
        (Some("0"), Some("-1"), None, None, None),
        (Some("0"), Some("0"), None, None, None),
        (Some("0"), Some(reset.as_str()), None, None, Some(7)),
        (Some("0"), Some(passed_reset.as_str()), None, None, Some(0)),
        (Some("0"), Some(later.as_str()), Some("23"), Some(23), Some(86_400)),
        (Some("0"), Some(reset.as_str()), Some("bad-retry"), None, Some(7)),
        (Some("0"), Some("bad-reset"), Some("bad-retry"), None, None),
        (None, None, Some("Sun, 06 Nov 1994 08:49:37 GMT"), Some(7), None),
        (None, None, Some("Sun, 06 Nov 1994 08:49:37 +0000"), None, None),
        (None, None, Some("18446744073709551616"), Some(86_400), None),
    ] {
        let mut response = ureq::http::Response::builder().status(403);
        for (name, value) in
            [("X-RateLimit-Remaining", remaining), ("X-RateLimit-Reset", reset), ("Retry-After", retry_after)]
        {
            if let Some(value) = value {
                response = response.header(name, value);
            }
        }
        let mut response = response.body(ureq::Body::builder().data(b"private body".to_vec())).unwrap();
        let observed = observe_notification_response(&mut response, 3, now);
        assert_eq!(observed.http_failure(), HttpFailure::Authentication);
        assert_eq!(observed.throttling.retry_after_seconds(), expected_retry);
        assert_eq!(observed.throttling.exhausted_reset_seconds(), expected_reset);
        assert_eq!(observed.body, Err(culprit_notify::ResponseBodyError::TooLarge));
    }
}

#[cfg(all(test, unix))]
#[test]
fn notifier_config_and_collector_config_refuse_symlinks_and_fifos_without_blocking() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};

    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("cfg.json");
    std::fs::write(&real, "{}").unwrap();
    let link = dir.path().join("cfg-link.json");
    symlink(&real, &link).unwrap();

    // Symlinked config and FIFO config must be refused without blocking.
    let fifo = dir.path().join("cfg.fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

    let run = |path: PathBuf, label: &'static str| {
        let fifo_unblock = path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(NotifierConfig::from_file(&path));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(res) => {
                let _ = handle.join();
                assert!(res.is_err(), "{label} must be refused");
            }
            Err(_) => {
                let _ = std::fs::OpenOptions::new().read(true).write(true).open(&fifo_unblock);
                let _ = handle.join();
                panic!("{label} blocked on FIFO");
            }
        }
    };
    run(link, "NotifierConfig symlink");
    run(fifo, "NotifierConfig FIFO");
}
