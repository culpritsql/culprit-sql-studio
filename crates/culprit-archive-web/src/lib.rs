//! Source-free HTTP handler for shared browser access to telemetry archives.
//! Contains zero database drivers, zero collector schedulers and zero write-store features.
#[cfg(test)]
use culprit_protocol::WarehouseAzureProfile;

mod api;
mod disclosure;
mod request_policy;
mod runtime;
pub use request_policy::{PublicOrigin, RequestRefusal};
pub use runtime::{EvidenceRuntime, evidence_runtime};

use api::{ApiFailure, ApiRequest, ApiResult};
use culprit_core::warehouse_projection::BuiltinWarehouseReplies;
use culprit_evidence::reader_contract::{IncidentTime, WarehouseFleetReader, WarehouseIncidentReader};

use culprit_core::{WarehouseIncidentView, compare_archived_windows};
use culprit_evidence::reader_contract::FleetReadFailure;
#[cfg(test)]
use culprit_model::plan::WireDepth;
use culprit_model::plan::WireShape;
use culprit_model::{
    error::{Error, ErrorCode, Result},
    error_detail::CollectionStop,
    limits::{OperationGuard, QUERY_TIMEOUT},
    plan::{
        digest,
        export::{ExportFormat, ExportOptions},
    },
    t,
};
use culprit_plans::PlanScope;
#[cfg(test)]
use culprit_plans::{PlanReadError, PlanSource};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};
use culprit_protocol::{
    PublishedResourceRequest, WarehouseArtifactQuery, WarehouseFleetRequest, WarehouseWindowComparisonQuery,
    WarehouseWindowQuery,
};
use culprit_protocol::{
    WarehouseConnectionInfo, WarehouseConnectionRef, WarehouseConnectionSettings, WarehouseEndpoint, WarehouseRecovery,
};
pub use culprit_warehouse::evidence::EvidenceConfig;
#[cfg(test)]
use runtime::BuiltinWarehouseReplay;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;

pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CONCURRENT_REQUESTS: usize = 32;

pub struct ArchiveWebOptions {
    pub connection_name: String,
    pub bind: SocketAddr,
    pub ui_dist: Option<PathBuf>,
    pub require_auth_header: Option<String>,
    pub public_origins: Vec<PublicOrigin>,
    pub allow_unauthenticated_network: bool,
}

impl ArchiveWebOptions {
    pub fn validate(&self) -> Result<()> {
        if self.connection_name.trim().is_empty() || self.connection_name.len() > 128 {
            return Err(Error::invalid(t!("archive_web.cli.invalid_config")));
        }
        if let Some(header) = &self.require_auth_header
            && (header.trim().is_empty()
                || header.len() > 128
                || !header.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            return Err(Error::invalid(t!("archive_web.cli.invalid_config")));
        }
        if !self.bind.ip().is_loopback() && self.require_auth_header.is_none() && !self.allow_unauthenticated_network {
            return Err(Error::invalid(t!("archive_web.cli.auth_required")));
        }
        Ok(())
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

/// Read-only archive operations for a host that has already authorized the caller.
/// The host owns authentication, access to the selected resource and request concurrency.
/// This service verifies the archive revision, validates evidence and redacts the reply.
pub struct ArchiveApi {
    roster: Arc<culprit_model::Roster>,
    connection: WarehouseConnectionInfo,
    incidents: Arc<dyn WarehouseIncidentReader<BuiltinWarehouseReplies>>,
    fleet: Arc<dyn WarehouseFleetReader>,
}

impl ArchiveApi {
    pub fn new(
        connection: WarehouseConnectionInfo,
        incidents: Arc<dyn WarehouseIncidentReader<BuiltinWarehouseReplies>>,
        fleet: Arc<dyn WarehouseFleetReader>,
        roster: Arc<culprit_model::Roster>,
    ) -> Self {
        Self { roster, connection, incidents, fleet }
    }

    pub fn connection_info_from_config(
        name: &str,
        config: &EvidenceConfig,
        runtime: &EvidenceRuntime,
    ) -> Result<WarehouseConnectionInfo> {
        let (warehouse, recovery) = runtime.archive_settings(config)?;
        let invalid = |_| Error::invalid(t!("archive_web.cli.invalid_config"));
        let warehouse: WarehouseEndpoint = serde_json::from_value(warehouse).map_err(invalid)?;
        let recovery: WarehouseRecovery = serde_json::from_value(recovery).map_err(invalid)?;
        let settings = WarehouseConnectionSettings {
            pipeline: config.pipeline.clone(),
            shard: config.shard.clone(),
            warehouse,
            recovery,
        };
        let revision = digest(
            &serde_json::to_vec(&("archive-web-connection-v1", name, &settings))
                .map_err(|_| Error::internal(t!("archive_web.cli.invalid_config")))?,
        );
        Ok(WarehouseConnectionInfo {
            reference: WarehouseConnectionRef { name: name.into(), revision },
            settings,
            password_saved: true,
        })
    }

    pub async fn dispatch(
        &self,
        method: &str,
        path: &str,
        language: Option<&str>,
        body: &[u8],
        cancellation: &CancellationToken,
    ) -> HttpResponse {
        if body.len() > MAX_HTTP_BODY_BYTES {
            return HttpResponse { status: 413, content_type: "text/plain; charset=utf-8", body: Vec::new() };
        }
        let request = ApiRequest::new(&self.connection.reference, language, body, cancellation);
        culprit_model::i18n::scope_async(request.language, async {
            self.dispatch_api(method, path, &request).await.unwrap_or_else(ApiFailure::response)
        })
        .await
    }

    async fn dispatch_api(&self, method: &str, path: &str, request: &ApiRequest<'_>) -> ApiResult<HttpResponse> {
        let cancellation = request.cancellation;
        let response = match (method, path) {
            ("GET", "/api/archive/mode") => json_ok(&serde_json::json!({ "kind": "archive-web" })),
            ("GET", "/api/archive/connections") => json_ok(&[&self.connection]),
            ("POST", "/api/archive/fleet") => {
                let query: WarehouseFleetRequest = request.archive()?;
                query.validate().map_err(ApiFailure::BadRequest)?;
                if let Some(engine) = query.filter.engine.as_ref() {
                    self.roster.require(engine).map_err(ApiFailure::BadRequest)?;
                }
                match self.fleet.fleet_for_request(&query, cancellation).await {
                    Ok(report) if self.roster.admit_value(&report).is_ok() => json_ok(&report),
                    Ok(_) => archive_reader_failure(),
                    Err(FleetReadFailure::Request(error)) => return Err(ApiFailure::BadRequest(error)),
                    Err(FleetReadFailure::Reader(error)) => archive_reader_error(&error),
                }
            }
            ("POST", "/api/archive/resources") => {
                let query: PublishedResourceRequest = request.archive()?;
                query.validate().map_err(ApiFailure::BadRequest)?;
                let report = self.incidents.resources(&query, cancellation).await?;
                for resource in &report.resources {
                    self.roster.require(&resource.engine)?;
                }
                json_ok(&report)
            }
            ("POST", "/api/archive/incident") => {
                let (resource, clock) = request.incident()?;
                resource.validate().map_err(ApiFailure::BadRequest)?;
                let time = clock.selection(&resource).map_err(ApiFailure::BadRequest)?;
                let mut report = self.incidents.incident(&resource, time, cancellation).await?;
                if let IncidentTime::Window { window, as_of } = time
                    && (report.from != window.from || report.until != window.until || report.recorded_before != as_of)
                {
                    return Err(culprit_model::error_detail::DeliveryProblem::DestinationChanged.error().into());
                }
                disclosure::incident_report(&mut report, &resource.database, &self.roster, &[])?;
                let view = WarehouseIncidentView::new(report);
                json_ok(&culprit_model::present_json_for_owners(
                    &view,
                    &self.roster,
                    culprit_model::AdviceDisclosure::Redacted,
                )?)
            }
            ("POST", "/api/archive/window") => {
                let query: WarehouseWindowQuery = request.archive()?;
                query.validate().map_err(ApiFailure::BadRequest)?;
                let mut report = self.incidents.window(&query, cancellation).await?;
                let database = &query.resource.database;
                self.roster.admit_value(&report).map_err(Error::from)?;
                disclosure::verify_blocking_targets(&report, database)?;
                let fallback_engines = disclosure::collect_claimed_engines(&(&report.originals, &report.published))?;
                disclosure::incident_report(&mut report.incidents, database, &self.roster, &fallback_engines)?;
                if let Some(schema) = report.telemetry.as_mut().and_then(|telemetry| telemetry.schema.as_mut()) {
                    disclosure::schema(schema, &self.roster)?;
                }
                json_ok(&culprit_model::present_json_for_owners(
                    &report,
                    &self.roster,
                    culprit_model::AdviceDisclosure::Redacted,
                )?)
            }
            ("POST", "/api/archive/window-comparison") => {
                let query: WarehouseWindowComparisonQuery = request.archive()?;
                query.validate().map_err(ApiFailure::BadRequest)?;
                // One after the other in this request's own slot, each within the limits of a single window's read.
                let mut reports = Vec::with_capacity(2);
                for window in query.windows() {
                    let report = self.incidents.window(&window, cancellation).await?;
                    self.roster.admit_value(&report).map_err(Error::from)?;
                    reports.push(report);
                }
                let comparison = compare_archived_windows(query, &reports[0], &reports[1], &self.roster)?;
                json_ok(&culprit_model::present_json_for_owners(
                    &comparison,
                    &self.roster,
                    culprit_model::AdviceDisclosure::Redacted,
                )?)
            }
            ("POST", "/api/archive/artifacts") => {
                let query: WarehouseArtifactQuery = request.archive()?;
                query.validate().map_err(ApiFailure::BadRequest)?;
                let mut report = self.incidents.artifacts(&query, cancellation).await?;
                for record in &mut report.records {
                    disclosure::artifact_plans(&mut record.artifacts, &record.engine, &self.roster)?;
                }
                self.respond_with_plans(&report)
            }
            ("POST", "/api/plans/parse") => self.respond_with_plans(&request.plan(&self.roster, api::parse).await?),
            ("POST", "/api/plans/diff") => json_ok(&request.plan(&self.roster, api::compare).await?),
            ("POST", "/api/plans/export-plan") => json_ok(&request.plan(&self.roster, disclosure::export_plan).await?),
            ("POST", "/api/plans/export-diff") => json_ok(&request.plan(&self.roster, disclosure::export_diff).await?),
            _ => json_error(404, &Error::not_found(t!("archive_web.http.read_only"))),
        };
        Ok(response)
    }

    /// Only the final HTTP encoding sees rendered SQL. Each projected plan selects
    /// its own admitted owner, including plans nested in an artifact collection.
    fn respond_with_plans<T: Serialize>(&self, value: &T) -> HttpResponse {
        culprit_model::advice_sql::with_roster_presentation(
            &self.roster,
            culprit_model::AdviceDisclosure::Redacted,
            || json_ok(value),
        )
    }
}

pub struct ArchiveWebApp {
    api: ArchiveApi,
    ui_dist: Option<PathBuf>,
    require_auth_header: Option<String>,
    public_origins: Vec<PublicOrigin>,
}

impl ArchiveWebApp {
    pub fn new(api: ArchiveApi, options: ArchiveWebOptions) -> Self {
        Self {
            api,
            ui_dist: options.ui_dist,
            require_auth_header: options.require_auth_header.map(|h| h.to_ascii_lowercase()),
            public_origins: options.public_origins,
        }
    }

    pub async fn dispatch(
        &self,
        local: SocketAddr,
        method: &str,
        target: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
        cancellation: &CancellationToken,
    ) -> HttpResponse {
        let path = match request_policy::checked_request_path(local, &self.public_origins, method, target, headers) {
            Ok(path) => path,
            Err(refusal) => return refusal.response(),
        };
        if path == "/healthz" && method == "GET" {
            return json_ok(&serde_json::json!({ "ok": true, "mode": "archive-web" }));
        }
        if let Some(required) = &self.require_auth_header {
            let authenticated = headers.get(required).is_some_and(|value| !value.trim().is_empty());
            if !authenticated {
                return json_error(401, &Error::new(ErrorCode::PermissionDenied, t!("archive_web.http.unauthorized")));
            }
        }
        if path.starts_with("/api/") {
            let language = headers.get("x-culprit-lang").map(String::as_str);
            return self.api.dispatch(method, path, language, body, cancellation).await;
        }
        if method != "GET" && method != "HEAD" {
            return HttpResponse {
                status: 405,
                content_type: "text/plain; charset=utf-8",
                body: b"Method Not Allowed".to_vec(),
            };
        }
        self.serve_static(path)
    }

    fn serve_static(&self, path: &str) -> HttpResponse {
        const MAX_STATIC_ASSET_BYTES: u64 = 16 * 1024 * 1024;
        let not_found =
            || HttpResponse { status: 404, content_type: "text/plain; charset=utf-8", body: b"Not Found".to_vec() };
        let Some(root) = &self.ui_dist else {
            return HttpResponse {
                status: 404,
                content_type: "text/plain; charset=utf-8",
                body: b"UI bundle not configured (--ui-dist)".to_vec(),
            };
        };
        let Ok(canonical_root) = root.canonicalize() else {
            return not_found();
        };
        let relative = path.trim_start_matches('/');
        let requested = if relative.is_empty() { "index.html" } else { relative };
        let Some(target) = safe_join(root, requested) else {
            return HttpResponse { status: 400, content_type: "text/plain; charset=utf-8", body: b"Bad path".to_vec() };
        };
        let resolved = match std::fs::symlink_metadata(&target) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => root.join("index.html"),
            Ok(meta) if meta.file_type().is_dir() => root.join("index.html"),
            Ok(_) => target,
            Err(_) => return not_found(),
        };
        let Ok(canonical_resolved) = resolved.canonicalize() else {
            return not_found();
        };
        if !canonical_resolved.starts_with(&canonical_root) {
            return not_found();
        }
        let Ok(bytes) = culprit_admission::durable_fs::read_regular_bounded(&resolved, MAX_STATIC_ASSET_BYTES) else {
            return not_found();
        };
        if resolved.file_name().and_then(|n| n.to_str()) == Some("index.html")
            && let Ok(html) = String::from_utf8(bytes.clone())
        {
            let injected = if let Some(pos) = html.find("<html") {
                format!("{} data-culprit-archive-web=\"true\"{}", &html[..pos + 5], &html[pos + 5..])
            } else {
                format!("<html data-culprit-archive-web=\"true\">{html}</html>")
            };
            return HttpResponse { status: 200, content_type: "text/html; charset=utf-8", body: injected.into_bytes() };
        }
        HttpResponse { status: 200, content_type: mime_for(&resolved), body: bytes }
    }
}

fn safe_join(root: &Path, relative: &str) -> Option<PathBuf> {
    let mut out = root.to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

fn mime_for(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionEnvelope<T> {
    connection: WarehouseConnectionRef,
    request: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParsePlanBody {
    text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DiffPlansBody {
    a: Box<serde_json::value::RawValue>,
    b: Box<serde_json::value::RawValue>,
    name_a: String,
    name_b: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportPlanBody {
    plan: Box<serde_json::value::RawValue>,
    title: String,
    format: ExportFormat,
    options: ExportOptions,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportDiffBody {
    a: Box<serde_json::value::RawValue>,
    b: Box<serde_json::value::RawValue>,
    name_a: String,
    name_b: String,
    format: ExportFormat,
    options: ExportOptions,
}

/// Say where a request stops being readable. JSON's own words would repeat what the caller sent.
fn parse_request<T: serde::de::DeserializeOwned>(body: &[u8], lang: &str) -> Result<T> {
    serde_json::from_slice(body).map_err(|error| {
        culprit_model::i18n::scope(lang, || {
            Error::invalid(culprit_model::message!(
                "archive_web.http.invalid_request",
                reason = culprit_plans::json_parse_message(&error, Some(body))
            ))
        })
    })
}

fn json_ok<T: Serialize>(value: &T) -> HttpResponse {
    match serde_json::to_vec(value) {
        Ok(body) => HttpResponse { status: 200, content_type: "application/json; charset=utf-8", body },
        Err(err) => json_error(500, &Error::internal(err.to_string())),
    }
}

fn json_error(status: u16, error: &Error) -> HttpResponse {
    let body = serde_json::to_vec(error)
        .unwrap_or_else(|_| br#"{"code":"internal","message":"internal error","hint":null}"#.to_vec());
    HttpResponse { status, content_type: "application/json; charset=utf-8", body }
}

fn archive_reader_failure() -> HttpResponse {
    json_error(500, &Error::internal(t!("collection.source_stopped")))
}

fn archive_reader_error(error: &Error) -> HttpResponse {
    use culprit_model::error::ErrorDetail;

    if error.detail == Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)) {
        return json_error(504, &CollectionStop::TimedOut.error());
    }
    archive_reader_failure()
}

static BLOCKING_TASKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

type ArchivePlanScope<'a> = PlanScope<'a, AnyNativePlan, ExtendedEventsBatch>;

fn plan_scope(roster: &culprit_model::Roster) -> ArchivePlanScope<'_> {
    PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(roster) }
}

fn decode_plan_pair(
    plans: &ArchivePlanScope<'_>,
    before: &serde_json::value::RawValue,
    after: &serde_json::value::RawValue,
) -> Result<[Plan; 2]> {
    plans.rebuild_returned_pair(WireShape::returned(before.get())?, WireShape::returned(after.get())?)
}

fn exported_at() -> String {
    chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string()
}

async fn run_blocking<T: Send + 'static>(
    cancellation: &CancellationToken,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let guard = OperationGuard::new(QUERY_TIMEOUT)?;
    let handle = guard.handle();
    let permit = tokio::select! {
        biased;
        _ = cancellation.cancelled() => return Err(CollectionStop::Cancelled.error()),
        permit = tokio::time::timeout(handle.remaining(), BLOCKING_TASKS.acquire()) => permit
            .map_err(|_| Error::new(ErrorCode::Timeout, t!("engine.operation.busy")))?
            .map_err(|_| Error::internal(t!("engine.operation.unavailable")))?,
    };
    let cancellation = cancellation.clone();
    let language = culprit_model::i18n::LanguageContext::current();
    tokio::task::spawn_blocking(move || {
        language.run(move || {
            let _permit = permit;
            let check = || {
                if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { handle.check() }
            };
            check()?;
            let result = work();
            check()?;
            result
        })
    })
    .await
    .map_err(|_| Error::internal(t!("engine.operation.stopped")))?
}

#[cfg(test)]
mod tests {
    use culprit_model::error::{Error, ErrorCode, Result};
    use culprit_portable_roster::{AnyNativePlan, BuiltinPlan as Plan, engine_ids as ids};
    use culprit_protocol::{
        PublishedResourceRequest, PublishedResourceSelector, WarehouseArtifactQuery, WarehouseFleetRequest,
        WarehouseWindowQuery,
    };

    #[path = "../../../../tests/support/disclosure.rs"]
    #[allow(dead_code, reason = "The archive needs only some of the planted values")]
    mod disclosure_probe;
    mod fleet_fixture;
    #[path = "../../../../tests/support/hidden_value.rs"]
    mod hidden_value;
    mod incident_window;
    mod window_comparison;

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use culprit_core::warehouse_projection::{
        WarehouseArtifactsTask, WarehouseIncidentTask, WarehouseResourcesTask, WarehouseWindowTask,
    };
    use culprit_core::{IncidentReadReport, PublishedResources, WarehouseArtifactReport, WarehouseWindowReport};
    use culprit_evidence::reader_contract::WarehouseFleetTask;
    use culprit_protocol::{WarehouseFleetReport, WarehouseFleetSummary};

    #[tokio::test]
    async fn cancelled_plan_work_never_starts_or_publishes_a_late_result() {
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let skipped = run_blocking::<()>(&cancelled, || panic!("cancelled before admission")).await;
        assert_eq!(CollectionStop::from_error(&skipped.unwrap_err()), CollectionStop::Cancelled);

        let cancellation = CancellationToken::new();
        let child = cancellation.child_token();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            run_blocking(&child, move || {
                started.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
                Ok(())
            })
            .await
        });
        ready.await.unwrap();
        cancellation.cancel();
        tokio::task::yield_now().await;
        assert!(!task.is_finished(), "the worker still owns its permit");
        release.send(()).unwrap();
        assert_eq!(CollectionStop::from_error(&task.await.unwrap().unwrap_err()), CollectionStop::Cancelled);
    }

    type IncidentReply = dyn Fn(IncidentTime<'_>) -> Result<IncidentReadReport> + Send + Sync;
    type WindowReply = dyn Fn(&WarehouseWindowQuery) -> Result<WarehouseWindowReport> + Send + Sync;

    #[derive(Default)]
    struct StubReader {
        collector_target: Option<culprit_protocol::WarehouseCollectorTarget>,
        fleet_reads: AtomicUsize,
        fleet_error: Option<fn() -> Error>,
        incident_reply: Option<Arc<IncidentReply>>,
        window_reply: Option<Arc<WindowReply>>,
    }

    impl WarehouseIncidentReader<BuiltinWarehouseReplies> for StubReader {
        fn resources<'a>(
            &'a self,
            request: &'a PublishedResourceRequest,
            _: &'a CancellationToken,
        ) -> WarehouseResourcesTask<'a> {
            Box::pin(async move {
                request.validate()?;
                Ok(PublishedResources {
                    as_of: request.as_of.clone(),
                    window: request.window.clone(),
                    resources: vec![],
                    next: None,
                    discovery_complete: true,
                    gaps: vec![],
                    candidate_rows: 0,
                    archive_work: Default::default(),
                    recovery_metadata_reads: 0,
                })
            })
        }
        fn window<'a>(
            &'a self,
            request: &'a WarehouseWindowQuery,
            _: &'a CancellationToken,
        ) -> WarehouseWindowTask<'a> {
            let reply = self.window_reply.clone();
            Box::pin(async move {
                if let Some(reply) = reply {
                    return reply(request);
                }
                Err::<WarehouseWindowReport, _>(Error::not_found("none"))
            })
        }
        fn artifacts<'a>(
            &'a self,
            _: &'a WarehouseArtifactQuery,
            _: &'a CancellationToken,
        ) -> WarehouseArtifactsTask<'a> {
            Box::pin(async { Err::<WarehouseArtifactReport, _>(Error::not_found("none")) })
        }
        fn incident<'a>(
            &'a self,
            _: &'a PublishedResourceSelector,
            time: IncidentTime<'a>,
            _: &'a CancellationToken,
        ) -> WarehouseIncidentTask<'a> {
            let reply = self.incident_reply.clone();
            Box::pin(async move {
                if let Some(reply) = reply {
                    return reply(time);
                }
                Err::<IncidentReadReport, _>(Error::not_found("none"))
            })
        }
    }

    impl WarehouseFleetReader for StubReader {
        fn fleet<'a>(&'a self, request: &'a WarehouseFleetRequest, _: &'a CancellationToken) -> WarehouseFleetTask<'a> {
            self.fleet_reads.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                request.validate()?;
                if let Some(error) = self.fleet_error {
                    return Err(error());
                }
                Ok(WarehouseFleetReport {
                    request: request.clone(),
                    summary: WarehouseFleetSummary::default(),
                    rows: vec![],
                    next: None,
                    discovery_complete: true,
                    gaps: vec![],
                    candidate_rows: 0,
                    archive_work: Default::default(),
                    qualifications: vec![],
                    collector_targets: self.collector_target.clone().map(|target| vec![target]),
                })
            })
        }
    }

    fn test_connection() -> WarehouseConnectionInfo {
        WarehouseConnectionInfo {
            reference: WarehouseConnectionRef { name: "prod-adx".into(), revision: "a".repeat(64) },
            settings: WarehouseConnectionSettings {
                pipeline: "prod".into(),
                shard: "shard-0".into(),
                warehouse: WarehouseEndpoint::Adx {
                    endpoint: "https://cluster.kusto.windows.net".into(),
                    database: "telemetry".into(),
                    authentication: WarehouseAzureProfile { name: "adx".into(), tenant: None },
                },
                recovery: WarehouseRecovery::AzureBlob {
                    account: "acct".into(),
                    container: "telemetry".into(),
                    prefix: "prod".into(),
                    authentication: WarehouseAzureProfile { name: "blob".into(), tenant: None },
                },
            },
            password_saved: true,
        }
    }

    fn test_options() -> ArchiveWebOptions {
        ArchiveWebOptions {
            connection_name: "prod-adx".into(),
            bind: "0.0.0.0:8080".parse().unwrap(),
            ui_dist: None,
            require_auth_header: None,
            public_origins: Vec::new(),
            allow_unauthenticated_network: true,
        }
    }

    fn web_app<R>(reader: Arc<R>, options: ArchiveWebOptions, roster: Arc<culprit_model::Roster>) -> ArchiveWebApp
    where
        R: WarehouseIncidentReader<BuiltinWarehouseReplies> + WarehouseFleetReader + 'static,
    {
        ArchiveWebApp::new(ArchiveApi::new(test_connection(), reader.clone(), reader, roster), options)
    }

    fn test_app(options: ArchiveWebOptions) -> ArchiveWebApp {
        options.validate().unwrap();
        let reader = Arc::new(StubReader::default());
        web_app(reader, options, Arc::new(culprit_portable_roster::builtin_roster()))
    }

    #[test]
    fn non_loopback_bind_requires_explicit_proxy_auth_or_override() {
        let mut opts = ArchiveWebOptions { allow_unauthenticated_network: false, ..test_options() };
        assert!(opts.validate().is_err());
        opts.require_auth_header = Some("X-MS-CLIENT-PRINCIPAL-ID".into());
        assert!(opts.validate().is_ok());
    }

    async fn get(
        app: &ArchiveWebApp,
        local: &str,
        path: &str,
        host: Option<&str>,
        origin: Option<&str>,
    ) -> HttpResponse {
        let headers = [("host", host), ("origin", origin)]
            .into_iter()
            .filter_map(|(name, value)| value.map(|value| (name.into(), value.into())))
            .collect();
        app.dispatch(local.parse().unwrap(), "GET", path, &headers, b"", &CancellationToken::new()).await
    }

    const LOOPBACK: &str = "127.0.0.1:8080";
    const NETWORK: &str = "192.0.2.10:8080";
    const CONNECTIONS: &str = "/api/archive/connections";

    fn maximum_depth_saved_plan() -> String {
        let native = (0..culprit_model::plan::MAX_PLAN_DEPTH)
            .map(|level| format!("{}-> Sort", "    ".repeat(level)))
            .collect::<Vec<_>>()
            .join("\n");
        serde_json::to_string(&fixture_parse_plan(&native).unwrap()).unwrap()
    }

    #[test]
    fn typed_diff_requests_decode_both_plans_on_a_worker_stack() {
        let saved = maximum_depth_saved_plan();
        let body = format!(r#"{{"a":{saved},"b":{saved},"nameA":"before","nameB":"after"}}"#);
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let request: DiffPlansBody = parse_request(body.as_bytes(), "en").unwrap();
                let roster = culprit_portable_roster::builtin_roster();
                let plans = plan_scope(&roster);
                let [a, b] = decode_plan_pair(&plans, &request.a, &request.b).unwrap();
                assert_eq!(a.depth(), culprit_model::plan::MAX_PLAN_DEPTH);
                assert_eq!(b.depth(), culprit_model::plan::MAX_PLAN_DEPTH);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[tokio::test]
    async fn plan_endpoints_return_the_localized_typed_failure_without_the_request_value() {
        let marker = "archive-plan-marker";
        let plan = serde_json::json!({"root":{"id":marker},"engine":"mysql","total_cost":1});
        let app = test_app(test_options());
        let headers = BTreeMap::from([
            ("host".into(), LOOPBACK.into()),
            ("content-type".into(), "application/json".into()),
            ("x-culprit-lang".into(), "fr".into()),
        ]);
        for (endpoint, request) in [
            ("parse", serde_json::json!({(marker):""})),
            ("diff", serde_json::json!({"a":plan,"b":plan,"nameA":"a","nameB":"b"})),
            ("export-plan", serde_json::json!({"plan":plan,"title":"plan","format":"markdown","options":{}})),
            (
                "export-diff",
                serde_json::json!({"a":plan,"b":plan,"nameA":"a","nameB":"b","format":"markdown","options":{}}),
            ),
        ] {
            // The raw error can quote the unknown envelope field or the wrong-typed Plan ID.
            let body = format!("\n\n{request}");
            let response = app
                .dispatch(
                    LOOPBACK.parse().unwrap(),
                    "POST",
                    &format!("/api/plans/{endpoint}"),
                    &headers,
                    body.as_bytes(),
                    &Default::default(),
                )
                .await;
            assert_eq!(response.status, 400, "{endpoint}");
            let wire = String::from_utf8(response.body).unwrap();
            assert!(!wire.contains(marker), "{endpoint}: {wire}");
            let value: serde_json::Value = serde_json::from_str(&wire).unwrap();
            assert_eq!(value["code"], "invalid_input", "{endpoint}: {wire}");
            if endpoint == "parse" {
                let payload = body.lines().nth(2).unwrap();
                let column = payload.find(marker).unwrap() + marker.len() + 1;
                assert_eq!(
                    value,
                    serde_json::json!({
                        "code":"invalid_input",
                        "message":format!("Impossible de lire la requête : données invalides à la ligne 3, colonne {column}"),
                        "hint":null
                    }),
                    "{endpoint}"
                );
            } else {
                let text = plan.to_string();
                let error = culprit_model::i18n::scope("fr", || {
                    WireShape::new(text.as_bytes(), WireDepth::Saved).err().unwrap()
                });
                assert_eq!(value, serde_json::to_value(error).unwrap(), "{endpoint}");
            }
        }
    }

    #[tokio::test]
    async fn plan_import_refuses_an_excluded_engine_before_its_native_codec() {
        let reader = Arc::new(StubReader::default());
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap());
        let expected = culprit_model::i18n::scope("en", || roster.require(&ids::POSTGRES).unwrap_err());
        let options = ArchiveWebOptions { require_auth_header: Some("X-User".into()), ..test_options() };
        let app = web_app(reader, options, roster);
        let headers = BTreeMap::from([
            ("host".into(), LOOPBACK.into()),
            ("content-type".into(), "application/json".into()),
            ("x-culprit-lang".into(), "en".into()),
            ("x-user".into(), "fixture".into()),
        ]);
        for text in
            [r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5}}]"#, r#"{"Plan":null}"#]
        {
            let body = serde_json::to_vec(&serde_json::json!({ "text": text })).unwrap();
            let response = app
                .dispatch(LOOPBACK.parse().unwrap(), "POST", "/api/plans/parse", &headers, &body, &Default::default())
                .await;
            assert_eq!(response.status, 400, "{text}");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&response.body).unwrap(),
                serde_json::to_value(&expected).unwrap(),
                "{text}"
            );
        }
    }

    fn fixture_parse_plan(text: &str) -> std::result::Result<Plan, PlanReadError> {
        let roster = culprit_portable_roster::builtin_roster();
        culprit_plans::read_plan_in(text, PlanSource::Detect, true, plan_scope(&roster), |_, _| {})
    }

    const FILTERED_SCAN: &str = r#"[{"Plan":{
        "Node Type":"Seq Scan","Schema":"public","Relation Name":"orders",
        "Startup Cost":0.0,"Total Cost":420.5,"Plan Rows":500,"Plan Width":8,
        "Filter":"(status = 'archive_private_value')","Rows Removed by Filter":20000,
        "Actual Rows":500,"Actual Loops":1,"Actual Total Time":12.5
    }}]"#;

    fn scan_insight(plan: &serde_json::Value) -> &serde_json::Value {
        plan["insights"]["items"].as_array().unwrap().iter().find(|item| item["rule"] == "scan-filter").unwrap()
    }

    async fn post_plan(app: &ArchiveWebApp, endpoint: &str, request: serde_json::Value) -> serde_json::Value {
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        let response = app
            .dispatch(
                LOOPBACK.parse().unwrap(),
                "POST",
                &format!("/api/plans/{endpoint}"),
                &headers,
                &serde_json::to_vec(&request).unwrap(),
                &Default::default(),
            )
            .await;
        let value: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(response.status, 200, "{endpoint}: {value}");
        let text = value.to_string();
        for marker in ["archive_private_value", "FORGED_SQL", "FORGED_VIEW"] {
            assert!(!text.contains(marker), "{endpoint}: {value}");
        }
        value
    }

    #[tokio::test]
    async fn archive_browser_plan_round_trip_renders_advice_and_ignores_returned_sql_and_view() {
        use serde_json::json;

        let app = test_app(test_options());
        let parsed = post_plan(&app, "parse", json!({"text":FILTERED_SCAN})).await;
        let sql = scan_insight(&parsed)["fix_sql"].as_str().unwrap();
        assert!(sql.contains("public.orders") && sql.contains("status"), "{sql}");
        assert!(parsed["raw"].is_null());
        assert_eq!(parsed["view"]["cost_basis"], 420.5);
        assert!(parsed["view"]["query"].is_null());

        let scope = plan_scope(&app.api.roster);
        let wire = serde_json::to_vec(&parsed).unwrap();
        let saved = WireShape::new(&wire, WireDepth::Saved).unwrap();
        assert!(saved.decode_in::<AnyNativePlan>(&scope, None).is_err(), "presented SQL is not saved advice");

        let mut tampered = parsed.clone();
        let mut forged = scan_insight(&parsed).clone();
        forged["fix_sql"] = json!("FORGED_SQL");
        tampered["insights"]["items"] = json!([forged]);
        tampered["view"] = json!({"note": "FORGED_VIEW"});
        let pair = json!({"a":parsed,"b":tampered,"nameA":"before","nameB":"after"});
        let request: DiffPlansBody = parse_request(&serde_json::to_vec(&pair).unwrap(), "en").unwrap();
        let [before, after] = decode_plan_pair(&scope, &request.a, &request.b).unwrap();
        assert!(before.insights.is_some() && before.view.is_some());
        assert_eq!(before.encode_wire().unwrap(), after.encode_wire().unwrap());
        let diff = post_plan(&app, "diff", pair).await;
        assert_eq!(diff["same_shape"], true);
        let exported = post_plan(
            &app,
            "export-plan",
            json!({
                "plan":tampered,"title":"Orders","format":"markdown","options":{"redact":false}
            }),
        )
        .await;
        assert!(exported["contents"].as_str().unwrap().contains("orders"));
        let comparison = |format| {
            json!({
                "a":tampered,"b":parsed,"nameA":"before","nameB":"after","format":format,
                "options":{"redact":false,"notes":[{"title":"<script>slower</script> where status = 'archive_private_value'"}]}
            })
        };
        let compared = post_plan(&app, "export-diff", comparison("html")).await;
        assert_eq!(compared["name"], "plan-comparison.html");
        assert_eq!(compared["format"], "html");
        let html = compared["contents"].as_str().unwrap();
        assert!(html.contains("<html") && html.contains("<h1>") && html.contains("<footer>"));
        assert!(html.contains("<li>&lt;script&gt;slower&lt;/script&gt; where status = ") && !html.contains("<script>"));
        let markdown = post_plan(&app, "export-diff", comparison("markdown")).await;
        assert_eq!(markdown["name"], "plan-comparison.md");
        assert_eq!(markdown["format"], "markdown");
        let document = markdown["contents"].as_str().unwrap();
        assert!(document.starts_with("## ") && document.contains("slower") && !document.contains("<script>"));
    }

    #[tokio::test]
    async fn archive_plan_rebuilds_relative_costs_for_a_small_join() {
        let app = test_app(test_options());
        let sql = r#"<ShowPlanXML><BatchSequence><Batch><Statements>
            <StmtSimple StatementText="SELECT * FROM orders" StatementSubTreeCost="0.00657038"><QueryPlan>
            <RelOp NodeId="0" PhysicalOp="Nested Loops" LogicalOp="Inner Join" EstimateRows="1" EstimatedTotalSubtreeCost="0.00657038">
                <NestedLoops>
                    <RelOp NodeId="2" PhysicalOp="Index Seek" EstimateRows="1" EstimatedTotalSubtreeCost="0.0032831"><IndexScan /></RelOp>
                    <RelOp NodeId="4" PhysicalOp="Key Lookup" EstimateRows="1" EstimatedTotalSubtreeCost="0.0032831"><IndexScan /></RelOp>
                </NestedLoops>
            </RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        let parsed = post_plan(&app, "parse", serde_json::json!({"text":sql})).await;
        let view = &parsed["view"];
        assert_eq!(view["cost_basis"], 0.00657038);
        let nodes = view["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 3);
        let own = |index: usize| nodes[index]["layout_own_share"].as_f64().unwrap();
        assert!((own(0) + own(1) + own(2) - 1.0).abs() < 1e-10);
        assert!((own(1) - 0.49968).abs() < 0.00001);
        assert_eq!(own(1), own(2));
        assert!(view["timed_total_ms"].is_null());
    }

    #[test]
    fn archive_artifact_plans_render_under_their_own_record_owner() {
        use culprit_core::WarehouseDefinitionArtifact;
        use culprit_model::plan::DefinitionPayload;
        use culprit_protocol::{DefinitionContentKind, WarehouseArtifactText};

        let app = test_app(test_options());
        let text = FILTERED_SCAN.replace("archive_private_value", "?");
        let mut plan = fixture_parse_plan(&text).unwrap();
        crate::plan_fixture::edit(&mut plan, |facts| {
            let stale = facts.view.as_mut().unwrap();
            stale.cost_basis = 1.0;
            stale.cost_note = Some("archive_private_value".into());
        });
        let mut artifacts = [WarehouseDefinitionArtifact {
            location: "/record/plan".into(),
            kind: DefinitionContentKind::Plan,
            label: "Orders".into(),
            payload: WarehouseArtifactText::Complete { payload: DefinitionPayload::from_redacted_text(text) },
            matches_requested_sql: false,
            plan: Some(Box::new(plan)),
            limitations: vec![],
        }];
        let mismatch = disclosure::artifact_plans(&mut artifacts, &ids::SQLITE, &app.api.roster).unwrap_err();
        let expected: Error = culprit_model::EngineRefusal::InvalidSource.into();
        assert_eq!(serde_json::to_value(mismatch).unwrap(), serde_json::to_value(expected).unwrap());
        let restricted = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
        let excluded = disclosure::artifact_plans(&mut artifacts, &ids::POSTGRES, &restricted).unwrap_err();
        assert_eq!(excluded.hint.as_deref(), Some("postgres"));
        disclosure::artifact_plans(&mut artifacts, &ids::POSTGRES, &app.api.roster).unwrap();
        let saved = serde_json::to_value(&artifacts).unwrap();
        assert!(scan_insight(&saved[0]["plan"])["fix_sql"]["parts"].is_array());
        let response = app.api.respond_with_plans(&artifacts);
        assert_eq!(response.status, 200);
        let presented: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(saved[0]["payload"], presented[0]["payload"]);
        let plan = &presented[0]["plan"];
        assert!(plan["raw"].is_null());
        assert_eq!(plan["view"]["cost_basis"], 420.5);
        assert!(!plan["view"].to_string().contains("archive_private_value"));
        assert_eq!(plan["view"]["nodes"][0]["cost_share"], 1.0);
        assert!(scan_insight(plan)["fix_sql"].as_str().unwrap().contains("public.orders"));
    }

    #[tokio::test]
    async fn public_plan_exports_withhold_literals_when_the_request_asks_for_original_text() {
        let app = test_app(test_options());
        let plan = fixture_parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Filter":"(secret = 'fixture_private_value' AND enabled = true)"}}"#).unwrap();
        let mut portable = plan.portable().clone();
        portable.root.object = Some("sales.shop.orders".into());
        portable.root.index = Some("ix;CANARY_INDEX".into());
        portable.root.names.alias = Some(culprit_model::SqlIdent::new("\u{202e}CANARY_ALIAS").unwrap());
        portable.root.names.relation = Some(culprit_model::PlanRelationName {
            catalog: Some(culprit_model::SqlIdent::new("sales").unwrap()),
            schema: Some(culprit_model::SqlIdent::new("shop").unwrap()),
            relation: culprit_model::SqlIdent::new("orders").unwrap(),
        });
        let plan = Plan::new(portable).unwrap();
        let other = fixture_parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let published = super::disclosure::plan(&plan, &roster).unwrap();
        // The alias and the index aren't names that an engine can report.
        let refused = |output: &str| assert!(!output.contains("CANARY") && !output.contains('\u{202e}'), "{output}");
        refused(&serde_json::to_string(&published).unwrap());
        assert_eq!(published.root.object.as_deref(), Some("sales.shop.orders"));
        let diff =
            culprit_plans::compare_in((&plan, "a"), (&other, "b"), Default::default(), plan_scope(&roster)).unwrap();
        let expected = serde_json::to_value(diff).unwrap();
        let headers = BTreeMap::from([
            ("host".into(), "127.0.0.1:8080".into()),
            ("content-type".into(), "application/json".into()),
        ]);
        for (endpoint, request, status) in [
            ("diff", serde_json::json!({"a":plan,"b":other,"nameA":"a","nameB":"b"}), 200),
            (
                "export-plan",
                serde_json::json!({"plan":plan,"title":"fixture_private_value","format":"markdown","options":{"redact":false,"notes":[]}}),
                200,
            ),
            (
                "export-plan",
                serde_json::json!({"plan":plan,"title":"fixture_private_value","format":"native","options":{"redact":false,"notes":[]}}),
                400,
            ),
        ] {
            let body = serde_json::to_vec(&request).unwrap();
            let response = app
                .dispatch(
                    LOOPBACK.parse().unwrap(),
                    "POST",
                    &format!("/api/plans/{endpoint}"),
                    &headers,
                    &body,
                    &Default::default(),
                )
                .await;
            assert_eq!(response.status, status, "{endpoint}");
            let json: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert!(!json.to_string().contains("fixture_private_value"), "{endpoint}: {json}");
            refused(&json.to_string());
            if endpoint == "diff" {
                for key in ["same_shape", "matches", "only_a", "only_b", "cost_a", "cost_b"] {
                    assert_eq!(json[key], expected[key], "{key}");
                }
            }
        }
    }

    #[tokio::test]
    async fn plan_compare_and_export_refuse_an_excluded_reply_owner() {
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap());
        let reader = Arc::new(StubReader::default());
        let app = web_app(reader, test_options(), roster);
        let plan = fixture_parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#).unwrap();
        let admitted = fixture_parse_plan("QUERY PLAN\n`--SCAN orders").unwrap();
        let headers = BTreeMap::from([
            ("host".into(), "127.0.0.1:8080".into()),
            ("content-type".into(), "application/json".into()),
        ]);
        for (endpoint, request) in [
            ("diff", serde_json::json!({"a":admitted,"b":plan,"nameA":"a","nameB":"b"})),
            ("export-plan", serde_json::json!({"plan":plan,"title":"plan","format":"markdown","options":{}})),
            (
                "export-diff",
                serde_json::json!({"a":admitted,"b":plan,"nameA":"a","nameB":"b","format":"markdown","options":{}}),
            ),
        ] {
            let body = serde_json::to_vec(&request).unwrap();
            let response = app
                .dispatch(
                    LOOPBACK.parse().unwrap(),
                    "POST",
                    &format!("/api/plans/{endpoint}"),
                    &headers,
                    &body,
                    &Default::default(),
                )
                .await;
            assert_eq!(response.status, 400, "{endpoint}");
            let error: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(error["message"], "Can't tell which database engine this is", "{endpoint}");
            assert_eq!(error["hint"], "postgres", "{endpoint}");
        }
    }

    #[tokio::test]
    async fn plan_import_reopens_a_maximum_depth_saved_plan() {
        let body = serde_json::to_vec(&serde_json::json!({ "text": maximum_depth_saved_plan() })).unwrap();
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        let response = test_app(test_options())
            .dispatch(LOOPBACK.parse().unwrap(), "POST", "/api/plans/parse", &headers, &body, &Default::default())
            .await;
        assert_eq!(response.status, 200);
        let reopened: Plan = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(reopened.depth(), culprit_model::plan::MAX_PLAN_DEPTH);
    }

    #[tokio::test]
    async fn wildcard_listener_accepts_direct_hosts_for_the_actual_destination() {
        let app = test_app(test_options());
        for host in ["localhost", "localhost:8080", "127.0.0.1", "127.0.0.1:8080", "[::1]", "[::1]:8080"] {
            assert_eq!(get(&app, LOOPBACK, CONNECTIONS, Some(host), None).await.status, 200, "{host}");
        }
        assert_eq!(get(&app, NETWORK, CONNECTIONS, Some(NETWORK), None).await.status, 200);
        for (local, host) in [
            (LOOPBACK, None),
            (LOOPBACK, Some("archive.example")),
            (LOOPBACK, Some("localhost.example")),
            (LOOPBACK, Some("user@localhost")),
            (LOOPBACK, Some("localhost:")),
            (LOOPBACK, Some("localhost:65536")),
            (LOOPBACK, Some("localhost:8081")),
            (LOOPBACK, Some("::1")),
            (LOOPBACK, Some("127.0.0.2")),
            (NETWORK, Some("archive.example")),
            (NETWORK, Some("localhost")),
            (NETWORK, Some("192.0.2.11:8080")),
        ] {
            let refused = get(&app, local, CONNECTIONS, host, None).await;
            assert_eq!(refused.status, 403, "{local} {host:?}");
            assert!(refused.body.is_empty());
        }
    }

    #[tokio::test]
    async fn origin_must_match_the_direct_host_scheme_and_port_even_on_health_checks() {
        let app = test_app(ArchiveWebOptions { require_auth_header: Some("X-User".into()), ..test_options() });
        for origin in [None, Some("http://LOCALHOST:8080")] {
            assert_eq!(get(&app, LOOPBACK, "/healthz", Some("localhost:8080"), origin).await.status, 200);
        }
        for origin in [
            "http://elsewhere.example:8080",
            "http://127.0.0.1:8080",
            "https://localhost:8080",
            "http://localhost",
            "http://localhost:8080/path",
            "http://localhost:8080/",
            "null",
            "",
        ] {
            let refused = get(&app, LOOPBACK, "/healthz", Some("localhost:8080"), Some(origin)).await;
            assert_eq!(refused.status, 403, "{origin}");
            assert!(refused.body.is_empty());
        }
        assert_eq!(get(&app, LOOPBACK, "/healthz", Some("archive.example"), None).await.status, 403);
    }

    #[tokio::test]
    async fn configured_public_origins_are_accepted_with_any_accepted_host() {
        let app = test_app(ArchiveWebOptions {
            public_origins: ["https://archive.example", "https://other.example:8443"]
                .map(|o| o.parse().unwrap())
                .into(),
            ..test_options()
        });
        for local in [LOOPBACK, NETWORK] {
            for (host, origin) in [
                ("archive.example", None),
                ("archive.example:443", Some("https://ARCHIVE.example")),
                ("archive.example", Some("https://archive.example:443")),
                ("archive.example", Some("https://other.example:8443")),
                ("other.example:8443", Some("https://other.example:8443")),
            ] {
                assert_eq!(get(&app, local, CONNECTIONS, Some(host), origin).await.status, 200);
            }
        }
        for (host, origin) in [
            ("archive.example", Some("http://archive.example")),
            ("archive.example", Some("https://archive.example:8443")),
            ("foreign.example", Some("https://archive.example")),
            ("archive.example:8443", None),
            ("archive.example.test", None),
            ("other.example", None),
        ] {
            assert_eq!(get(&app, NETWORK, CONNECTIONS, Some(host), origin).await.status, 403);
        }
        assert_eq!(get(&app, LOOPBACK, CONNECTIONS, Some("localhost"), None).await.status, 200);
    }

    fn fleet_request_body() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "connection": test_connection().reference,
            "request": WarehouseFleetRequest { as_of: "2026-04-01T12:00:00Z".into(), ..Default::default() }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn embedded_archive_checks_size_and_revision_before_reading_and_matches_http() {
        let reader = Arc::new(StubReader::default());
        let app = web_app(reader.clone(), test_options(), Arc::new(culprit_portable_roster::builtin_roster()));
        let api = &app.api;
        let cancel = CancellationToken::new();
        let path = "/api/archive/fleet";
        let oversized = vec![0; MAX_HTTP_BODY_BYTES + 1];
        assert_eq!(api.dispatch("POST", path, None, &oversized, &cancel).await.status, 413);
        let body = fleet_request_body();
        let mut stale: serde_json::Value = serde_json::from_slice(&body).unwrap();
        stale["connection"]["revision"] = "b".repeat(64).into();
        let stale = serde_json::to_vec(&stale).unwrap();
        assert_eq!(api.dispatch("POST", path, None, &stale, &cancel).await.status, 409);
        assert_eq!(reader.fleet_reads.load(Ordering::SeqCst), 0);
        let reply = api.dispatch("POST", path, None, &body, &cancel).await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, fleet_request(&app, &body).await.body);
        assert_eq!(reader.fleet_reads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn archive_envelopes_check_shape_then_revision_then_query() {
        use culprit_model::identity::DatabaseIdentity;
        use culprit_protocol::IncidentDatabaseSelector;
        use serde_json::json;

        let app = test_app(test_options());
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        let mut stale = app.api.connection.reference.clone();
        stale.revision = "b".repeat(64);
        let target = DatabaseIdentity::server(ids::MSSQL, "orders", "fixture.invalid", 14333, None);
        let invalid = PublishedResourceSelector {
            namespace_id: "missing-digest".into(),
            database: IncidentDatabaseSelector::from_route(&target).unwrap(),
        };
        let comparison = WarehouseWindowComparisonQuery { resource: invalid.clone(), ..window_comparison::query() };
        let fleet = WarehouseFleetRequest { page_rows: 0, ..Default::default() };
        for (path, mut body) in [
            ("/api/archive/fleet", json!({"connection": stale, "request": fleet})),
            (
                "/api/archive/incident",
                json!({"connection": stale, "resource": invalid, "around":"2026-04-01T12:00:00Z"}),
            ),
            ("/api/archive/window-comparison", json!({"connection": stale, "request": comparison})),
        ] {
            let post = |body: Vec<u8>| {
                let app = &app;
                let headers = &headers;
                async move {
                    app.dispatch(LOOPBACK.parse().unwrap(), "POST", path, headers, &body, &Default::default())
                        .await
                        .status
                }
            };
            let mut malformed = body.clone();
            malformed["unexpected"] = json!(true);
            assert_eq!(post(serde_json::to_vec(&malformed).unwrap()).await, 400, "{path}");
            assert_eq!(post(serde_json::to_vec(&body).unwrap()).await, 409, "{path}");
            body["connection"] = json!(app.api.connection.reference);
            assert_eq!(post(serde_json::to_vec(&body).unwrap()).await, 400, "{path}");
        }
    }

    #[tokio::test]
    async fn a_bad_archive_request_is_answered_with_its_field_and_without_its_value() {
        use serde_json::json;

        const PRIVATE: &str = "payroll-host";
        let app = test_app(test_options());
        let connection = json!(app.api.connection.reference);
        let query = json!(window_comparison::query());
        let resource = &query["resource"];
        let window = |request: &str| {
            json!({"resource": resource, "window": query[request], "as_of": PRIVATE, "view": "query-history",
                "page_rows": 1, "after": null})
        };
        let artifacts = json!({"resource": resource, "references": [], "full_payloads": false,
            "text": {"kind": "complete"}, "expected_sql_sha256": PRIVATE});
        let resources = json!({"as_of": PRIVATE, "window": null, "after": null, "page_rows": 1});
        let envelope = |request| json!({"connection": connection, "request": request});
        for (path, body, named) in [
            ("resources", envelope(resources), "as_of"),
            ("window", envelope(window("recent")), "as_of"),
            ("artifacts", envelope(artifacts), "references"),
            ("incident", json!({"connection": connection, "resource": resource, "around": PRIVATE}), "around"),
            ("resources", envelope(json!({ PRIVATE: PRIVATE })), "line 1"),
        ] {
            let body = serde_json::to_vec(&body).unwrap();
            let reply =
                app.api.dispatch("POST", &format!("/api/archive/{path}"), None, &body, &Default::default()).await;
            let said = String::from_utf8(reply.body).unwrap();
            assert_eq!(reply.status, 400, "{path}: {said}");
            assert!(said.contains(named) && !said.contains(PRIVATE), "{path}: {said}");
        }
    }

    #[tokio::test]
    async fn archive_fleet_refuses_an_excluded_filter_after_validation_before_calling_the_reader() {
        let reader = Arc::new(StubReader::default());
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap());
        let app = web_app(reader.clone(), test_options(), roster);
        let mut request = WarehouseFleetRequest { as_of: "2026-04-01T12:00:00Z".into(), ..Default::default() };
        request.filter.engine = Some(ids::POSTGRES);
        let malformed = WarehouseFleetRequest { page_rows: 0, ..request.clone() };
        let invalid = malformed.validate().unwrap_err();
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        for (request, status, message, hint) in [
            (malformed, 400, invalid.message.as_str(), invalid.hint.as_deref()),
            (request, 400, "Can't tell which database engine this is", Some("postgres")),
        ] {
            let body =
                serde_json::to_vec(&serde_json::json!({"connection":test_connection().reference,"request":request}))
                    .unwrap();
            let response = app
                .dispatch(LOOPBACK.parse().unwrap(), "POST", "/api/archive/fleet", &headers, &body, &Default::default())
                .await;
            assert_eq!(response.status, status);
            let error: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(error["message"], message);
            assert_eq!(error["hint"].as_str(), hint);
        }
        assert_eq!(reader.fleet_reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn archive_fleet_filter_discloses_roster_only_after_authentication() {
        let body = filtered_fleet_body();
        let mut auth_refusals = Vec::new();
        for (engine, status, reads) in [(ids::POSTGRES, 200, 1), (ids::SQLITE, 400, 0)] {
            let reader = Arc::new(StubReader::default());
            let options = ArchiveWebOptions { require_auth_header: Some("X-User".into()), ..test_options() };
            let roster = Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap());
            let app = web_app(reader.clone(), options, roster);
            let mut headers =
                BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
            let denied = app
                .dispatch(LOOPBACK.parse().unwrap(), "POST", "/api/archive/fleet", &headers, &body, &Default::default())
                .await;
            assert_eq!(denied.status, 401);
            assert_eq!(reader.fleet_reads.load(Ordering::SeqCst), 0);
            auth_refusals.push(denied.body);

            headers.insert("x-user".into(), "archive-reader".into());
            let reply = app
                .dispatch(LOOPBACK.parse().unwrap(), "POST", "/api/archive/fleet", &headers, &body, &Default::default())
                .await;
            assert_eq!(reply.status, status);
            assert_eq!(reader.fleet_reads.load(Ordering::SeqCst), reads);
            let value: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            if status == 200 {
                assert_eq!(value["rows"], serde_json::json!([]));
            } else {
                assert_eq!(value["hint"], "postgres");
            }
        }
        assert_eq!(auth_refusals[0], auth_refusals[1]);
    }

    #[tokio::test]
    async fn archive_fleet_reader_failures_do_not_become_client_refusals() {
        use culprit_model::error_detail::DeliveryProblem;

        let failures: [fn() -> Error; 6] = [
            || DeliveryProblem::InvalidContract.error(),
            || Error::invalid("private reader input"),
            || Error::new(ErrorCode::AuthFailed, "private warehouse credential"),
            || Error::not_found("private warehouse row"),
            || Error::new(ErrorCode::Unsupported, "private warehouse schema"),
            || Error::new(ErrorCode::Timeout, "private transport timeout"),
        ];
        for failure in failures {
            let reader = Arc::new(StubReader { fleet_error: Some(failure), ..Default::default() });
            let roster = Arc::new(culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap());
            let app = web_app(reader.clone(), test_options(), roster);
            let reply = fleet_request(&app, &filtered_fleet_body()).await;
            assert_eq!(reply.status, 500);
            assert_eq!(reader.fleet_reads.load(Ordering::SeqCst), 1);
            assert_eq!(reply.body, archive_reader_failure().body);
        }
        let reader =
            Arc::new(StubReader { fleet_error: Some(|| CollectionStop::TimedOut.error()), ..Default::default() });
        let app = web_app(
            reader,
            test_options(),
            Arc::new(culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap()),
        );
        assert_eq!(fleet_request(&app, &filtered_fleet_body()).await.status, 504);
    }

    async fn fleet_request(app: &ArchiveWebApp, body: &[u8]) -> HttpResponse {
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        app.dispatch(LOOPBACK.parse().unwrap(), "POST", "/api/archive/fleet", &headers, body, &Default::default()).await
    }

    #[tokio::test]
    async fn archive_fleet_validates_the_issued_cursor_before_the_warehouse_query() {
        use culprit_auth::CredentialProfile;
        use culprit_core::telemetry::fixture::ReadOnlyFixture;
        use culprit_evidence::analytical::read_store::AnalyticalReadStore;
        use culprit_evidence::delivery::object_store::transport::ObjectReadTransport;
        use culprit_protocol::{WarehouseFleetCursor, WarehouseFleetSort};
        use culprit_warehouse::{
            evidence::{EvidenceRecoveryProvider, EvidenceStoreConfig, EvidenceStoreProvider},
            recovery_config::{RecoveryConfig, RecoveryOptions},
        };

        struct FixtureAdapters(ReadOnlyFixture);
        impl EvidenceRecoveryProvider for FixtureAdapters {
            fn name(&self) -> &str {
                "fixture-recovery"
            }
            fn configure(
                &self,
                _: &serde_json::Value,
                _: &str,
                _: &dyn culprit_auth::CredentialResolver,
            ) -> Result<Arc<dyn ObjectReadTransport>> {
                Ok(self.0.transport())
            }
        }
        impl EvidenceStoreProvider for FixtureAdapters {
            fn name(&self) -> &str {
                "fixture-store"
            }
            fn configure(
                &self,
                _: &serde_json::Value,
                _: &str,
                _: &dyn culprit_auth::CredentialResolver,
            ) -> Result<Arc<dyn AnalyticalReadStore>> {
                Ok(self.0.store.clone())
            }
        }

        let fixture = fleet_fixture::retained_finding().await;
        let adapters = Arc::new(FixtureAdapters(fixture.with_fleet_lookahead()));
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let runtime = EvidenceRuntime::empty(roster.clone(), BuiltinWarehouseReplay::default())
            .with_recovery_provider(adapters.clone())
            .unwrap()
            .with_evidence_store_provider(adapters.clone())
            .unwrap();
        let config = EvidenceConfig {
            pipeline: "pipeline".into(),
            shard: "shard-0".into(),
            credentials: BTreeMap::from([(
                "fixture".into(),
                CredentialProfile::password_environment("fixture", "CULPRIT_TEST_PASSWORD"),
            )]),
            recovery: RecoveryConfig {
                provider: "fixture-recovery".into(),
                options: RecoveryOptions::new(),
                credential: "fixture".into(),
            },
            warehouse: EvidenceStoreConfig {
                provider: "fixture-store".into(),
                options: serde_json::json!({}),
                credential: "fixture".into(),
            },
        };
        let service = Arc::new(runtime.evidence(&config).unwrap());
        let app = web_app(service, test_options(), roster);
        let mut request =
            WarehouseFleetRequest { as_of: "2020-01-01T12:10:00Z".into(), page_rows: 1, ..Default::default() };
        let body = |request: &WarehouseFleetRequest| {
            serde_json::to_vec(&serde_json::json!({
                "connection": test_connection().reference, "request": request
            }))
            .unwrap()
        };
        let first = fleet_request(&app, &body(&request)).await;
        assert_eq!(first.status, 200);
        let first: serde_json::Value = serde_json::from_slice(&first.body).unwrap();
        let cursor: WarehouseFleetCursor = serde_json::from_value(first["next"].clone()).unwrap();
        request.after = Some(cursor);
        assert_eq!(adapters.0.store.fleet_queries(), 1);
        let mut different_selection = request.clone();
        different_selection.sort = WarehouseFleetSort::Resource;
        let bad = fleet_request(&app, &body(&different_selection)).await;
        assert_eq!(bad.status, 400);
        assert_eq!(adapters.0.store.fleet_queries(), 1);
        let resumed = fleet_request(&app, &body(&request)).await;
        assert_eq!(resumed.status, 200);
        assert_eq!(adapters.0.store.fleet_queries(), 2);
    }

    fn filtered_fleet_body() -> Vec<u8> {
        let mut request = WarehouseFleetRequest { as_of: "2026-04-01T12:00:00Z".into(), ..Default::default() };
        request.filter.engine = Some(ids::POSTGRES);
        serde_json::to_vec(&serde_json::json!({"connection": test_connection().reference, "request": request})).unwrap()
    }

    #[tokio::test]
    async fn archive_fleet_refuses_an_excluded_collector_target_in_a_nonempty_reply() {
        use culprit_protocol::{CollectorConnectionOutcome, WarehouseCollectorTarget};

        let reader = Arc::new(StubReader {
            collector_target: Some(WarehouseCollectorTarget {
                connection_id: "collection".into(),
                connection_name: "shop".into(),
                engine: ids::POSTGRES,
                connection_outcome: CollectorConnectionOutcome::Success,
                original_status: None,
                original_stop: None,
                started_at: "2026-04-01T11:59:00Z".into(),
                finished_at: "2026-04-01T12:00:00Z".into(),
                elapsed_ms: None,
                source_queries: None,
            }),
            ..Default::default()
        });
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        let request = fleet_request_body();
        for (engine, status) in [(ids::POSTGRES, 200), (ids::SQLITE, 500)] {
            let roster = Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap());
            let app = web_app(reader.clone(), test_options(), roster);
            let reply = app
                .dispatch(
                    LOOPBACK.parse().unwrap(),
                    "POST",
                    "/api/archive/fleet",
                    &headers,
                    &request,
                    &Default::default(),
                )
                .await;
            assert_eq!(reply.status, status);
            let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            if status == 200 {
                assert_eq!(body["collector_targets"][0]["engine"], "postgres");
            } else {
                assert_eq!(reply.body, archive_reader_failure().body);
            }
        }
    }

    #[tokio::test]
    async fn archive_plan_rendering_refuses_foreign_companions() {
        use culprit_model::EngineRefusal;
        use serde_json::json;

        let full = test_app(test_options());
        let reader = Arc::new(StubReader::default());
        let root_only = web_app(
            reader,
            test_options(),
            Arc::new(culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap()),
        );
        let before = fixture_parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#).unwrap();
        let mut mixed = serde_json::to_value(&before).unwrap();
        mixed["native"] = json!({"engine": "yugabyte", "facts": {"docdb": {"read_requests": 12}}});
        let refusal: Error = EngineRefusal::InvalidSource.into();
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        let peer = LOOPBACK.parse().unwrap();
        let cancellation = CancellationToken::new();
        for (route, request) in [
            ("/api/plans/export-plan", json!({"plan":mixed,"title":"Orders","format":"markdown","options":{}})),
            ("/api/plans/diff", json!({"a":mixed,"b":before,"nameA":"Before","nameB":"After"})),
            (
                "/api/plans/export-diff",
                json!({"a":mixed,"b":before,"nameA":"Before","nameB":"After","format":"markdown","options":{}}),
            ),
        ] {
            let body = serde_json::to_vec(&request).unwrap();
            for app in [&full, &root_only] {
                let refused = app.dispatch(peer, "POST", route, &headers, &body, &cancellation).await;
                assert_eq!(refused.status, 400, "{route}");
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&refused.body).unwrap(),
                    serde_json::to_value(&refusal).unwrap()
                );
            }
        }
    }

    #[tokio::test]
    async fn archive_export_diff_rejects_bad_format_before_an_excluded_second_plan() {
        let reader = Arc::new(StubReader::default());
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap());
        let app = web_app(reader, test_options(), roster);
        let pg = fixture_parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#).unwrap();
        let mut sqlite = pg.clone();
        crate::plan_fixture::edit(&mut sqlite, |sqlite| sqlite.engine = ids::SQLITE);
        let mut request = serde_json::json!({
            "a":sqlite,"b":pg,"nameA":"before","nameB":"after","format":"bad-format","options":{}
        });
        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        let peer = LOOPBACK.parse().unwrap();
        let cancellation = CancellationToken::new();
        let path = "/api/plans/export-diff";
        let bad_format = serde_json::to_vec(&request).unwrap();
        let full = test_app(test_options());
        let expected = full.dispatch(peer, "POST", path, &headers, &bad_format, &cancellation).await;
        let restricted = app.dispatch(peer, "POST", path, &headers, &bad_format, &cancellation).await;
        assert_eq!(expected.status, 400);
        assert_eq!((restricted.status, restricted.body), (expected.status, expected.body));

        request["format"] = serde_json::json!("markdown");
        let valid_format = serde_json::to_vec(&request).unwrap();
        let excluded = app.dispatch(peer, "POST", path, &headers, &valid_format, &cancellation).await;
        assert_eq!(excluded.status, 400);
        let error: serde_json::Value = serde_json::from_slice(&excluded.body).unwrap();
        assert_eq!(error["hint"], "postgres");
    }

    #[tokio::test]
    async fn authenticated_proxy_can_preserve_or_rewrite_host_on_a_browser_post() {
        let app = test_app(ArchiveWebOptions {
            public_origins: vec!["https://archive.example".parse().unwrap()],
            require_auth_header: Some("X-User".into()),
            ..test_options()
        });
        let body = fleet_request_body();
        let cancellation = CancellationToken::new();
        for (local, host) in [(LOOPBACK, "archive.example"), (LOOPBACK, LOOPBACK), (NETWORK, NETWORK)] {
            let headers = BTreeMap::from([
                ("Host".into(), host.into()),
                ("Origin".into(), "https://archive.example".into()),
                ("Content-Type".into(), "application/json".into()),
                ("x-user".into(), "viewer".into()),
            ]);
            let fleet = app
                .dispatch(local.parse().unwrap(), "POST", "/api/archive/fleet", &headers, &body, &cancellation)
                .await;
            assert_eq!(fleet.status, 200, "{local} {host}");
        }
    }

    #[tokio::test]
    async fn public_dispatch_refuses_foreign_origins_and_duplicate_policy_headers_regardless_of_case() {
        let app = test_app(test_options());
        let local = LOOPBACK.parse().unwrap();
        let cancellation = CancellationToken::new();
        for name in ["origin", "Origin", "ORIGIN"] {
            let mut headers =
                BTreeMap::from([("host".into(), LOOPBACK.into()), (name.into(), "http://127.0.0.1:8080".into())]);
            assert_eq!(app.dispatch(local, "GET", CONNECTIONS, &headers, b"", &cancellation).await.status, 200);
            headers.insert(name.into(), "https://foreign.example".into());
            assert_eq!(app.dispatch(local, "GET", CONNECTIONS, &headers, b"", &cancellation).await.status, 403);
        }
        for (name, value, status) in [
            ("host", LOOPBACK, 403),
            ("origin", "http://127.0.0.1:8080", 403),
            ("content-type", "application/json", 415),
        ] {
            let mut headers = BTreeMap::from([("host".into(), LOOPBACK.into())]);
            headers.insert(name.into(), value.into());
            assert_eq!(app.dispatch(local, "GET", CONNECTIONS, &headers, b"", &cancellation).await.status, 200);
            headers.insert(name.to_ascii_uppercase(), value.into());
            let refused = app.dispatch(local, "GET", CONNECTIONS, &headers, b"", &cancellation).await;
            assert_eq!(refused.status, status);
            assert!(refused.body.is_empty());
        }
    }

    #[tokio::test]
    async fn auth_header_gate_and_fleet_dispatch_work_without_live_sources() {
        let app = test_app(ArchiveWebOptions {
            require_auth_header: Some("X-MS-CLIENT-PRINCIPAL-ID".into()),
            ..test_options()
        });
        let local = "127.0.0.1:8080".parse().unwrap();
        let mut headers = BTreeMap::from([("host".into(), "localhost:8080".into())]);
        let cancellation = CancellationToken::new();

        let unauth = app.dispatch(local, "GET", "/api/archive/connections", &headers, b"", &cancellation).await;
        assert_eq!(unauth.status, 401);

        headers.insert("x-ms-client-principal-id".into(), "alice@contoso.com".into());
        let ok = app.dispatch(local, "GET", "/api/archive/connections", &headers, b"", &cancellation).await;
        assert_eq!(ok.status, 200);

        let body = fleet_request_body();
        headers.insert("origin".into(), "http://localhost:8080".into());
        headers.insert("content-type".into(), "Application/JSON; charset=utf-8".into());
        let fleet = app.dispatch(local, "POST", "/api/archive/fleet", &headers, &body, &cancellation).await;
        assert_eq!(fleet.status, 200);

        headers.remove("content-type");
        for content_type in
            [None, Some("text/plain"), Some("application/x-www-form-urlencoded"), Some("application/jsonp")]
        {
            if let Some(value) = content_type {
                headers.insert("content-type".into(), value.into());
            }
            let refused = app.dispatch(local, "POST", "/api/archive/fleet", &headers, &body, &cancellation).await;
            assert_eq!(refused.status, 415);
            assert!(refused.body.is_empty());
        }
    }

    #[tokio::test]
    async fn static_and_api_routes_require_absolute_targets_to_match_host() {
        assert!(safe_join(Path::new("/srv/ui"), "../etc/passwd").is_none());

        let dist = std::env::temp_dir().join(format!("culprit-archive-web-static-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dist);
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("index.html"), "<!doctype html><html lang=\"en\"><head></head><body></body></html>")
            .unwrap();
        std::fs::write(dist.join("app.js"), "export {};").unwrap();
        let ui_app = test_app(ArchiveWebOptions { ui_dist: Some(dist.clone()), ..test_options() });
        let index = get(&ui_app, LOOPBACK, "/", Some("localhost:8080"), None).await;
        assert_eq!(index.status, 200);
        let html = String::from_utf8(index.body).unwrap();
        assert!(html.contains("data-culprit-archive-web=\"true\""), "{html}");
        assert!(!html.contains("<script>"), "{html}");
        for path in ["/app.js", CONNECTIONS] {
            let relative = get(&ui_app, LOOPBACK, path, Some("localhost:8080"), None).await;
            assert_eq!(relative.status, 200);
            let matching = format!("http://LOCALHOST:8080{path}?v=1");
            let ok = get(&ui_app, LOOPBACK, &matching, Some("localhost:8080"), None).await;
            assert_eq!(ok.status, 200);
            assert_eq!(ok.content_type, relative.content_type);
            assert_eq!(ok.body, relative.body);
            for authority in ["foreign.example:8080", LOOPBACK, "localhost:8081"] {
                let conflicting = format!("http://{authority}{path}");
                let refused = get(&ui_app, LOOPBACK, &conflicting, Some("localhost:8080"), None).await;
                assert_eq!(refused.status, 400, "{conflicting}");
                assert!(refused.body.is_empty());
            }
        }
        let _ = std::fs::remove_dir_all(&dist);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn serve_static_refuses_symlinks_escaping_root_and_fifos_and_oversized_assets() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};

        let base = std::env::temp_dir().join(format!("culprit-archive-web-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dist = base.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        let outside = base.join("outside-secret.txt");
        std::fs::write(&outside, "CANARY_ARCHIVE_WEB_OUTSIDE_SECRET").unwrap();
        std::fs::write(dist.join("index.html"), "<!doctype html><html><body>ok</body></html>").unwrap();

        // Symlink inside ui_dist pointing outside root.
        let escape_link = dist.join("escape.js");
        symlink(&outside, &escape_link).unwrap();

        // FIFO inside ui_dist.
        let fifo = dist.join("hang.js");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        // Oversized asset (> 16 MiB).
        let huge = dist.join("huge.js");
        std::fs::write(&huge, vec![b'a'; 16 * 1024 * 1024 + 64]).unwrap();

        let ui_app = test_app(ArchiveWebOptions { ui_dist: Some(dist.clone()), ..test_options() });

        let escape_resp = get(&ui_app, LOOPBACK, "/escape.js", Some("localhost:8080"), None).await;
        assert_ne!(escape_resp.status, 200, "symlink escaping ui_dist must not return 200");
        assert!(
            !String::from_utf8_lossy(&escape_resp.body).contains("CANARY_ARCHIVE_WEB_OUTSIDE_SECRET"),
            "symlink escape leaked outside file"
        );

        let huge_resp = get(&ui_app, LOOPBACK, "/huge.js", Some("localhost:8080"), None).await;
        assert_ne!(huge_resp.status, 200, "oversized static asset must be refused");

        // FIFO must not block serve_static.
        let dist_for_thread = dist.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let app = test_app(ArchiveWebOptions { ui_dist: Some(dist_for_thread), ..test_options() });
            let resp = rt.block_on(get(&app, LOOPBACK, "/hang.js", Some("localhost:8080"), None));
            let _ = tx.send(resp.status);
        });
        let fifo_status = match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(status) => {
                let _ = handle.join();
                status
            }
            Err(_) => {
                let _ = std::fs::OpenOptions::new().read(true).write(true).open(&fifo);
                let _ = handle.join();
                let _ = std::fs::remove_dir_all(&base);
                panic!("serve_static blocked on FIFO");
            }
        };
        assert_ne!(fifo_status, 200, "FIFO asset must not return 200");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn archive_incident_and_window_routes_enforce_roster_database_match_and_redaction() {
        use culprit_core::{DerivedIncident, WindowSchemaCatalog, WindowTelemetry, WindowWorkload};
        use culprit_model::{
            catalog::ColumnInfo,
            deadlock::Deadlock,
            derived_diagnosis::{DerivedAttributionStatus, DerivedDisplayContext, DerivedParticipantRole},
            error_detail::DeliveryProblem,
            finding::Confidence,
            identity::DatabaseIdentity,
            plan::{ActivityClient, DefinitionPayload},
        };
        use culprit_protocol::{
            IncidentDatabaseSelector, IncidentReadGap, PublishedResourceWindow, WarehouseWindowView,
            blocking::Contended,
            derived_diagnosis::{
                CaseVerdict, DerivedCase, DerivedConfidence, DerivedImpact,
                participants::{
                    DerivedActor, DerivedParticipant, DerivedParticipantStatement, DerivedParticipants,
                    DerivedSharedWait, DerivedStatement, DerivedWaitCount, DerivedWhen,
                },
            },
            reports::incident_history_report::IncidentHistoryReport,
        };
        use serde_json::json;

        let route_db = DatabaseIdentity::server(ids::MSSQL, "ExactDB", "fixture.invalid", 14333, None);
        let other_db = DatabaseIdentity::server(ids::MSSQL, "OtherDB", "fixture.invalid", 14333, None);
        let expected_db = IncidentDatabaseSelector::from_route(&route_db).unwrap();
        let mismatched_db = IncidentDatabaseSelector::from_route(&other_db).unwrap();
        let selector = PublishedResourceSelector {
            namespace_id: digest(b"controlled archive namespace"),
            database: expected_db.clone(),
        };

        let sample: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/incident-history.sample.json")).unwrap();
        let mut history: IncidentHistoryReport = serde_json::from_value(sample["ongoing"].clone()).unwrap();
        let resolved: IncidentHistoryReport = serde_json::from_value(sample["resolved"].clone()).unwrap();
        history.entries.extend(resolved.entries);
        let mut entry = history.entries[0].clone();
        let original =
            entry.original.clone().or_else(|| entry.evidence.iter().find_map(|row| row.reference.clone())).unwrap();
        entry.original = Some(original.clone());
        let messages: culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages =
            serde_json::from_str(include_str!("../../../fixtures/incident-history.sample.messages.json")).unwrap();

        let participant = |id: &str, role| {
            let session = culprit_model::NativeActivityIdentity { id: id.into(), generation: "login".into() };
            let key = culprit_model::ActivityKey { session, request: None, transaction: None };
            let client = ActivityClient {
                application: Some(disclosure_probe::stored_client()),
                user: Some("canary_user".into()),
                host: Some("canary_host".into()),
            };
            DerivedParticipant::new(
                Some(DerivedActor::Activity(key)),
                DerivedWhen::look("2020-01-01T12:00:00Z"),
                [role],
            )
            .reported_by(Some(client), original.clone())
        };
        // The saved text still has its literal, so `/api/archive/incident` must actively run `redact_for_grammar`.
        let mut waited = participant("61", DerivedParticipantRole::Affected);
        waited.statements.push(DerivedParticipantStatement::Suffered {
            statement: DerivedStatement::new(DefinitionPayload::Available {
                text: "SELECT name FROM dbo.orders WHERE secret = 'CANARY_INCIDENT_SECRET'".into(),
                sha256: culprit_model::Digest::parse(&"c".repeat(64)).unwrap(),
                redaction_version: culprit_model::plan::REDACTION_VERSION,
                recompile_on_execution: None,
                is_cut: false,
            }),
        });
        let mut participants = DerivedParticipants::default();
        participants.entries.push(waited);
        participants.entries.push(participant("70", DerivedParticipantRole::LastKnownBlocker));
        participants.shared_waits.push(DerivedSharedWait {
            observed_at: "2020-01-01T12:00:00Z".into(),
            waited_for: Contended::Resource(disclosure_probe::locked_row()),
            object: Some("dbo.orders".into()),
            object_seen_at: None,
            object_kind: None,
            being_changed: None,
            by_type: vec![DerivedWaitCount { wait_type: "LCK_M_U".into(), waiters: 1 }],
            longest_ms: None,
            evidence: vec![original.clone()],
        });
        let base_report = IncidentReadReport {
            database: expected_db.clone(),
            from: "2020-01-01T11:55:00Z".into(),
            until: "2020-01-01T12:05:00Z".into(),
            recorded_before: "2020-01-01T13:00:00Z".into(),
            discovery_complete: false,
            incidents: vec![DerivedIncident {
                analysis_id: digest(b"archive-incident-test"),
                engine: ids::MSSQL,
                database: Some(expected_db.clone()),
                display: DerivedDisplayContext {
                    connection_alias: "saved-route".into(),
                    environment: None,
                    database_name: None,
                },
                entry,
                original_interval: None,
                trouble: None,
                revision_reference: original,
                victim_summary: messages.victim_summary.render(),
                earlier: None,
                case: DerivedCase::new(
                    CaseVerdict {
                        status: DerivedAttributionStatus::Unestablished,
                        headline: None,
                        confidence: DerivedConfidence { level: Confidence::Low, reasons: Vec::new() },
                        impact: DerivedImpact { score: 0.0, waiting: None, shares: vec![], over_day: vec![] },
                    },
                    Vec::new(),
                    participants,
                ),
                developer_action: messages.developer_action.render(),
                verification: messages.verification.render(),
                messages,
            }],
            interpretations: vec![],
            analyses: vec![],
            history,
            relationships: vec![],
            gaps: vec![IncidentReadGap::CandidateLimit],
            archive_work: Default::default(),
            candidate_rows: 1,
        };

        let headers =
            BTreeMap::from([("host".into(), LOOPBACK.into()), ("content-type".into(), "application/json".into())]);
        let peer = LOOPBACK.parse().unwrap();
        let cancellation = CancellationToken::new();
        let envelope_bytes = |res: &PublishedResourceSelector| {
            serde_json::to_vec(&json!({
                "connection": test_connection().reference,
                "resource": res,
                "around": "2020-01-01T12:00:00Z"
            }))
            .unwrap()
        };

        // 1. Invalid `envelope.resource.namespace_id` is rejected with 400 before calling the reader.
        let bad_selector =
            PublishedResourceSelector { namespace_id: "not-a-digest".into(), database: expected_db.clone() };
        let invalid_resp = test_app(test_options())
            .dispatch(peer, "POST", "/api/archive/incident", &headers, &envelope_bytes(&bad_selector), &cancellation)
            .await;
        assert_eq!(invalid_resp.status, 400);

        // 2. Unrostered engine (`mssql`) inside `IncidentReadReport` is rejected when roster only admits `sqlite`.
        let report_for_unrostered = base_report.clone();
        let unrostered_reader = Arc::new(StubReader {
            incident_reply: Some(Arc::new(move |_| Ok(report_for_unrostered.clone()))),
            ..Default::default()
        });
        let sqlite_only = Arc::new(culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap());
        let unrostered_app = web_app(unrostered_reader, test_options(), sqlite_only);
        let unrostered_resp = unrostered_app
            .dispatch(peer, "POST", "/api/archive/incident", &headers, &envelope_bytes(&selector), &cancellation)
            .await;
        assert_eq!(unrostered_resp.status, 400);
        let unrostered_err: serde_json::Value = serde_json::from_slice(&unrostered_resp.body).unwrap();
        assert_eq!(unrostered_err["hint"], "mssql");

        // 3. Mismatched `report.database` and mismatched `incident.database` both return `DestinationChanged`.
        let mut wrong_top_db = base_report.clone();
        wrong_top_db.database = mismatched_db.clone();
        let mut wrong_incident_db = base_report.clone();
        wrong_incident_db.incidents[0].database = Some(mismatched_db);
        let mut of_its_server = wrong_incident_db.clone();
        of_its_server.incidents[0].entry.target_scope = culprit_model::MeasurementScope::Server;
        for mismatched in [wrong_top_db, wrong_incident_db] {
            let reader = Arc::new(StubReader {
                incident_reply: Some(Arc::new(move |_| Ok(mismatched.clone()))),
                ..Default::default()
            });
            let app = web_app(reader, test_options(), Arc::new(culprit_portable_roster::builtin_roster()));
            let resp = app
                .dispatch(peer, "POST", "/api/archive/incident", &headers, &envelope_bytes(&selector), &cancellation)
                .await;
            assert_ne!(resp.status, 200);
            let err: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
            assert_eq!(err, serde_json::to_value(DeliveryProblem::DestinationChanged.error()).unwrap());
        }

        // 4. Valid rostered `/api/archive/incident` hides SQL literals and names every client, with or without a statement.
        // An incident of the whole server belongs to the page of each of its databases.
        let server_reader = Arc::new(StubReader {
            incident_reply: Some(Arc::new(move |_| Ok(of_its_server.clone()))),
            ..Default::default()
        });
        let server_app = web_app(server_reader, test_options(), Arc::new(culprit_portable_roster::builtin_roster()));
        let of_its_server = server_app
            .dispatch(peer, "POST", "/api/archive/incident", &headers, &envelope_bytes(&selector), &cancellation)
            .await;
        assert_eq!(of_its_server.status, 200);
        let report_ok = base_report.clone();
        let originals = disclosure_probe::OriginalDigests::default().withheld_in(&base_report);
        let ok_reader = Arc::new(StubReader {
            incident_reply: Some(Arc::new(move |_| Ok(report_ok.clone()))),
            ..Default::default()
        });
        let ok_app = web_app(ok_reader, test_options(), Arc::new(culprit_portable_roster::builtin_roster()));
        let ok_resp = ok_app
            .dispatch(peer, "POST", "/api/archive/incident", &headers, &envelope_bytes(&selector), &cancellation)
            .await;
        assert_eq!(ok_resp.status, 200);
        incident_window::same_disclosure(&selector, &base_report, &ok_resp.body).await;
        let wire = String::from_utf8(ok_resp.body).unwrap();
        assert!(!wire.contains("CANARY_INCIDENT_SECRET"), "/api/archive/incident leaked a literal: {wire}");
        assert_eq!(disclosure_probe::violation(&wire), None, "/api/archive/incident");
        assert!(wire.contains(disclosure_probe::LOCKED_ROW), "{wire}");
        let ok_json: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert!(!originals.is_empty());
        assert_eq!(originals.shown_in(&wire), None, "/api/archive/incident");
        assert_eq!(ok_json["report"]["incidents"][0]["revision_reference"]["payload_sha256"], "withheld");
        let shown = ok_json["report"]["incidents"][0]["case"]["participants"]["entries"].as_array().unwrap();
        assert_eq!(shown.len(), 2);
        for participant in shown {
            let client = &participant["client"];
            assert_eq!(
                [&client["application"], &client["user"], &client["host"]],
                [disclosure_probe::SHOWN_CLIENT, "canary_user", "canary_host"]
            );
        }
        assert_eq!(shown[1]["statements"], json!([]));
        let published_sql = shown[0]["statements"][0]["statement"]["sql"]["text"].as_str().unwrap();
        assert!(published_sql.contains("'?'"), "expected redacted SQL literal in `{published_sql}`");
        let mut answers = Vec::new();
        for value in hidden_value::TWO_VALUES {
            let mut report = base_report.clone();
            let definition = hidden_value::definition_with(value, &report.incidents[0].revision_reference);
            report.incidents[0].case.participants.entries[0].evidence.push(definition);
            let reader = Arc::new(StubReader {
                incident_reply: Some(Arc::new(move |_| Ok(report.clone()))),
                ..Default::default()
            });
            let app = web_app(reader, test_options(), Arc::new(culprit_portable_roster::builtin_roster()));
            let answer = app
                .dispatch(peer, "POST", "/api/archive/incident", &headers, &envelope_bytes(&selector), &cancellation)
                .await;
            assert_eq!(answer.status, 200);
            answers.push(String::from_utf8(answer.body).unwrap());
        }
        assert!(answers[0].contains("object-definitions"));
        hidden_value::assert_look_the_same("/api/archive/incident", [&answers[0], &answers[1]]);

        // 5. `/api/archive/window` serializes under `AdviceDisclosure::Redacted`, names who took part in a deadlock,
        // masks `WindowSchemaCatalog` expressions, and redacts embedded incidents.
        let roster = culprit_portable_roster::builtin_roster();
        let mssql_owner = roster.require(&ids::MSSQL).unwrap();
        let advice = mssql_owner
            .plan_policy()
            .index_advice(&["CANARY_ADVICE_CATALOG", "dbo", "orders"], &["status".into()], &[], None)
            .unwrap();
        let deadlock: Deadlock = culprit_model::with_roster_advice_fragments(&roster, Some(mssql_owner), || {
            serde_json::from_value(json!({
                "id": "dl-1",
                "at": "2020-01-01T12:02:00Z",
                "source": "system_health",
                "processes": [{
                    "id": "p1",
                    "session": "61",
                    "victim": true,
                    "statement": "SELECT 'CANARY_DEADLOCK_SECRET' FROM dbo.orders",
                    "procedure": null,
                    "login": "reader",
                    "host": "app-2",
                    "application": disclosure_probe::reported_client(),
                    "database": "ExactDB",
                    "isolation": null,
                    "wait_mode": "S",
                    "log_used": null
                }],
                "resources": [],
                "pattern": "key-lookup",
                "objects": ["CANARY_ADVICE_CATALOG.dbo.orders"],
                "headline": "",
                "explanation": "",
                "fixes": [{
                    "title": "Add index",
                    "detail": "",
                    "sql": advice,
                    "finding": null
                }],
                "advice_engine": "mssql"
            }))
        })
        .unwrap();
        let win_query = WarehouseWindowQuery {
            resource: selector.clone(),
            window: PublishedResourceWindow {
                from: "2020-01-01T11:55:00Z".into(),
                until: "2020-01-01T12:10:00Z".into(),
            },
            as_of: "2020-01-01T12:10:00Z".into(),
            view: WarehouseWindowView::PublishedAnswers,
            page_rows: 1,
            after: None,
        };
        let win_report = WarehouseWindowReport {
            request: win_query.clone(),
            discovery_complete: true,
            originals: vec![],
            workload: WindowWorkload::NotRequested,
            next: None,
            answers: Default::default(),
            incidents: base_report,
            incident_limitations: vec![],
            published: vec![],
            gaps: vec![],
            archive_work: Default::default(),
            qualifications: vec![],
            telemetry: Some(WindowTelemetry {
                deadlocks: vec![deadlock],
                schema: Some(WindowSchemaCatalog {
                    engine: ids::MSSQL,
                    observed_at: Some(culprit_model::UtcInstant::parse("2020-01-01T12:00:00Z").unwrap()),
                    tables: vec![],
                    indexes: vec![
                        serde_json::from_value(json!({
                            "schema": "dbo", "table": "orders", "name": "ix_state", "kind": "btree",
                            "columns": ["(state = 'CANARY_INDEX_KEY')"], "include": [],
                            "filter": "([state 7] = 'CANARY_INDEX_FILTER')",
                            "is_unique": false, "is_primary_key": false, "is_clustered": false, "is_disabled": false
                        }))
                        .unwrap(),
                    ],
                    columns: vec![ColumnInfo {
                        schema: "dbo".into(),
                        table: "orders".into(),
                        name: "secret".into(),
                        ordinal: 1,
                        data_type: "nvarchar(50)".into(),
                        nullable: false,
                        default: Some("'CANARY_SCHEMA_DEFAULT'".into()),
                        generated: false,
                    }],
                    foreign_keys: vec![],
                    missing_indexes: vec![],
                }),
                ..Default::default()
            }),
        };
        let win_originals = disclosure_probe::OriginalDigests::default().withheld_in(&win_report);
        assert!(!win_originals.is_empty());
        let win_reader = Arc::new(StubReader {
            window_reply: Some(Arc::new(move |_| Ok(win_report.clone()))),
            ..Default::default()
        });
        let window_app = web_app(win_reader, test_options(), Arc::new(roster));
        let win_body = serde_json::to_vec(&json!({
            "connection": test_connection().reference,
            "request": win_query
        }))
        .unwrap();
        let win_resp =
            window_app.dispatch(peer, "POST", "/api/archive/window", &headers, &win_body, &cancellation).await;
        assert_eq!(win_resp.status, 200, "{}", String::from_utf8_lossy(&win_resp.body));
        let win_wire = String::from_utf8(win_resp.body).unwrap();
        for forbidden in [
            "CANARY_DEADLOCK_SECRET",
            disclosure_probe::PASSWORD,
            "CANARY_SCHEMA_DEFAULT",
            "CANARY_INDEX_KEY",
            "CANARY_INDEX_FILTER",
            "CANARY_INCIDENT_SECRET",
        ] {
            assert!(!win_wire.contains(forbidden), "/api/archive/window leaked `{forbidden}`: {win_wire}");
        }
        let win_json: serde_json::Value = serde_json::from_str(&win_wire).unwrap();
        assert_eq!(win_originals.shown_in(&win_wire), None, "/api/archive/window");
        assert_eq!(
            win_json["incidents"]["incidents"][0]["case"]["participants"]["entries"][0]["client"]["application"],
            disclosure_probe::SHOWN_CLIENT
        );
        let participant = &win_json["telemetry"]["deadlocks"][0]["processes"][0];
        assert_eq!(
            [&participant["session"], &participant["login"], &participant["host"], &participant["application"]],
            ["61", "reader", "app-2", disclosure_probe::SHOWN_CLIENT]
        );
        let presented_fix_sql = win_json["telemetry"]["deadlocks"][0]["fixes"][0]["sql"]
            .as_str()
            .expect("AdviceSql must be presented as a rendered string under AdviceDisclosure::Redacted");
        assert!(presented_fix_sql.contains("[dbo].[orders]"), "unexpected presented fix SQL: {presented_fix_sql}");
        let schema = &win_json["telemetry"]["schema"];
        assert_eq!(schema["columns"][0]["default"], "'?'");
        assert_eq!(schema["indexes"][0]["columns"], json!(["(state = '?')"]));
        // The grammar of PostgreSQL or MySQL would take the 7 in this name for a value.
        assert_eq!(schema["indexes"][0]["filter"], "([state 7] = '?')");
    }
}

#[cfg(test)]
mod plan_fixture;
