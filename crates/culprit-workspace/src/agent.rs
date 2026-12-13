//! What coding agents may do with a saved connection, the approval queue the desktop app answers, and the audit log.
//!
//! Agents reach Culprit through `culprit mcp`. Findings, statistics, schema and estimated plans never execute application
//! SQL. Running a statement needs the connection's `query` access, a single read-only statement, and a person approving
//! that exact statement in the desktop app. Requests and decisions are private files in the data directory; a decision
//! carries a hash of the connection and the SQL, so it can't approve different text than the person saw.

#[cfg(test)]
std::thread_local! {
    pub(crate) static BEFORE_REPORT_SELECTION: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    pub(crate) static REPORT_SELECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

use crate::private_fs::io_error;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use culprit_core::error::AdmittedAgentRoute;
#[doc(hidden)]
pub use culprit_core::error::AgentReadFailure;
use culprit_core::{EngineId, Environment, Error, ErrorCode, LiveState, Report, Result, t};
use culprit_model::disclosure::SqlDisclosure;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Workspace;
use crate::private_fs;

/// Settled verification output plus typed masked finding IDs computed from each matched
/// finding's `Subject` and facts (never a check-name heuristic).
pub struct AgentVerification {
    pub verification: culprit_core::Verification,
    pub masked_finding_ids: BTreeMap<String, String>,
}

/// How long a person has to answer an approval request.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
/// The desktop app counts as running when it looked at the approval queue this recently.
const APP_ALIVE: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(200);
/// Requests and decisions nobody picked up are removed after this long.
const STALE: Duration = Duration::from_secs(300);
const AUDIT_ROTATE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_AUDIT_TIMESTAMP_BYTES: usize = 64;
const MAX_AUDIT_LABEL_CHARS: usize = 128;
const MAX_AUDIT_MESSAGE_CHARS: usize = 512;
const MAX_AUDIT_SQL_CHARS: usize = 2048;
const MAX_AUDIT_INDEXES: usize = 16;
const MAX_AUDIT_INDEX_CHARS: usize = 512;
const MAX_AUDIT_ENTRY_BYTES: usize = 8 * 1024;
const MAX_AUDIT_LINE_BYTES: usize = 64 * 1024;
const MAX_AUDIT_READ_BYTES: u64 = AUDIT_ROTATE_BYTES + 64 * 1024;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum AgentAccess {
    /// Agents don't see the connection at all.
    Off,
    /// Findings, query statistics, schema, live sessions and estimated plans. Nothing that runs application SQL.
    #[default]
    Stats,
    /// Also single read-only statements, each one approved by a person in the desktop app.
    Query,
}

impl AgentAccess {
    /// An unresolved selector is client input. Only a query grant can echo it in a diagnostic.
    pub fn selector_for_error(self, requested: &str) -> &str {
        if self == Self::Query { requested } else { culprit_model::REDACTED_PLACEHOLDER }
    }

    pub(crate) fn allows(self, granted: Self) -> bool {
        match self {
            Self::Query => granted == Self::Query,
            Self::Stats => granted != Self::Off,
            Self::Off => true,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AgentAccess::Off => "off",
            AgentAccess::Stats => "stats",
            AgentAccess::Query => "query",
        }
    }
}

/// A statement an agent wants to run, waiting for a person to approve or deny it in the desktop app.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct ApprovalRequest {
    pub id: String,
    pub connection: String,
    pub environment: Environment,
    pub tool: String,
    pub sql: String,
    /// SHA-256 of the connection name and the SQL. A decision only applies to this exact pair.
    pub hash: String,
    /// The agent's name as its MCP client reported it.
    pub client: String,
    pub requested_at: String,
    pub expires_at: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct Decision {
    id: String,
    hash: String,
    approved: bool,
    decided_at: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Approved,
    Denied,
    TimedOut,
    /// The desktop app isn't running, so nobody can approve.
    AppNotRunning,
    /// The approval was for different text than the agent sent.
    Changed,
}

impl ApprovalOutcome {
    /// Why a statement didn't run, with what to do about it. Said to the coding agent (`culprit mcp`), so in English.
    pub fn error(self, connection: &str) -> Error {
        let (message, hint) = match self {
            ApprovalOutcome::Approved => return Error::internal("approved"),
            ApprovalOutcome::Denied => {
                ("The statement was denied in the Culprit app", "Ask the person why before trying again")
            }
            ApprovalOutcome::TimedOut => (
                "Nobody approved the statement in the Culprit app within 60 seconds",
                "Ask the person to watch for the approval dialog in Culprit, then call run_query again",
            ),
            ApprovalOutcome::AppNotRunning => (
                "The Culprit desktop app isn't running, so nobody can approve the statement",
                "Ask the person to open Culprit, then call run_query again",
            ),
            ApprovalOutcome::Changed => (
                "The approval in the Culprit app was for different text than this statement",
                "Call run_query again with the statement you want to run",
            ),
        };
        Error::new(ErrorCode::PermissionDenied, format!("{message} ({connection})")).with_hint(hint)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutcome {
    Ok,
    Error,
    Denied,
}

/// One tool call by a coding agent. SQL text is recorded in grammar-redacted template form only.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct AuditEntry {
    pub ts: String,
    pub client: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    pub outcome: AuditOutcome,
    pub duration_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    /// Original byte length of the submitted SQL statement prior to redaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(skip)]
    pub sql_len: Option<usize>,
    /// Connection-scoped HMAC fingerprint from ingress stamping when a redaction key is available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(skip)]
    pub sql_fingerprint: Option<String>,
    // Redacted hypothetical CREATE INDEX statements accompanying an explain request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with_indexes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A queued audit carries only bounded redacted templates and the metadata derived at admission.
/// Private fields prevent a caller from supplying its own statement, length or fingerprint.
pub struct AuditStatement {
    destination: PathBuf,
    connection: Option<String>,
    policy: Option<SqlDisclosure>,
    sql: Option<String>,
    sql_len: Option<usize>,
    sql_fingerprint: Option<String>,
    with_indexes: Option<Vec<String>>,
}

fn bounded_audit_template(template: &str, policy: Option<SqlDisclosure>, limit: usize) -> String {
    match policy {
        Some(policy) if limit > 0 => crate::presentation::statement::bounded_template(template, policy, limit),
        _ => "…".into(),
    }
}

/// SHA-256 over the connection name and the SQL, hex-encoded.
pub fn approval_hash(connection: &str, sql: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(connection.as_bytes());
    ctx.update(&[0]);
    ctx.update(sql.as_bytes());
    hex(ctx.finish().as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn new_id() -> Result<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut bytes).map_err(|_| Error::internal(t!("engine.agent.no_randomness")))?;
    Ok(hex(&bytes))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

fn rfc3339(t: chrono::DateTime<chrono::Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn expired(expires_at: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(expires_at).map(|t| t < now()).unwrap_or(true)
}

fn older_than(path: &Path, age: Duration) -> bool {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|elapsed| elapsed > age)
}

struct Queue {
    dir: PathBuf,
}

/// Once published, the desktop request belongs to this guard until both queue files are removed.
/// Its synchronous destructor can withdraw the request during orderly async runtime shutdown.
struct PublishedApproval<'a> {
    queue: &'a Queue,
    id: &'a str,
    operation: Option<crate::RequestOperation>,
    active: bool,
}

impl<'a> PublishedApproval<'a> {
    fn new(queue: &'a Queue, id: &'a str) -> Self {
        let operation = crate::RequestOperation::current();
        if let Some(operation) = &operation {
            operation.approval_pending(true);
        }
        Self { queue, id, operation, active: true }
    }

    fn remove(&mut self) -> Result<()> {
        self.active = false;
        self.queue.remove(self.id)?;
        if let Some(operation) = &self.operation {
            operation.approval_pending(false);
        }
        Ok(())
    }
}

impl Drop for PublishedApproval<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.remove();
        }
    }
}

impl Queue {
    fn request(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.request.json"))
    }

    fn decision(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.decision.json"))
    }

    fn heartbeat(&self) -> PathBuf {
        self.dir.join("app.heartbeat")
    }

    fn ensure(&self) -> Result<()> {
        private_fs::create_dir(&self.dir).map_err(|e| io_error(&self.dir, e))
    }

    fn app_running(&self) -> bool {
        self.heartbeat().exists() && !older_than(&self.heartbeat(), APP_ALIVE)
    }

    fn write<T: Serialize>(&self, path: &Path, value: &T) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(value).map_err(|e| Error::internal(e.to_string()))?;
        private_fs::write_atomic(path, &bytes).map_err(|e| io_error(path, e))
    }

    fn read<T: for<'de> Deserialize<'de>>(&self, path: &Path) -> Option<T> {
        const MAX_APPROVAL_BYTES: u64 = 256 * 1024;
        serde_json::from_slice(&private_fs::read_regular_bounded(path, MAX_APPROVAL_BYTES).ok()?).ok()
    }

    // A desktop decision that read the request must publish before withdrawal removes both files.
    fn lock_decisions(&self) -> Result<fs::File> {
        let path = self.dir.join("decisions");
        private_fs::lock(&path).map_err(|error| io_error(&path, error))
    }

    fn remove(&self, id: &str) -> Result<()> {
        let _lock = self.lock_decisions()?;
        for file in [self.request(id), self.decision(id)] {
            match fs::remove_file(&file) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(io_error(&file, error)),
            }
        }
        Ok(())
    }

    /// Drop requests and decisions nobody will read any more.
    fn sweep(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.ends_with(".request.json") || name.ends_with(".decision.json")) && older_than(&path, STALE) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// Saved fields needed to list a connection or decide an agent grant.
pub struct AgentConnectionMetadata {
    pub name: String,
    pub agent_access: AgentAccess,
    pub environment: Environment,
    pub engine: EngineId,
    pub database: Option<String>,
    id: String,
}

impl AgentConnectionMetadata {
    fn new(name: String, row: crate::store::StoredConnection) -> Self {
        Self {
            name,
            agent_access: row.agent.unwrap_or_default(),
            environment: row.environment,
            engine: row.engine,
            database: row.database,
            id: row.id,
        }
    }

    pub fn latest_scan(&self, workspace: &Workspace) -> Option<crate::ReportSummary> {
        crate::reports::latest_summary(&workspace.paths.reports_dir(&self.id), None)
    }
}

/// A validated store snapshot for one tool call. All candidate names in the call see these same rows.
#[derive(Clone)]
pub struct AgentConnections {
    workspace: Arc<Workspace>,
    rows: Arc<BTreeMap<String, crate::store::StoredConnection>>,
}

impl AgentConnections {
    pub fn contains(&self, name: &str) -> bool {
        self.rows.contains_key(name)
    }

    pub fn read_if(&self, name: &str, visible: impl FnOnce(AgentAccess) -> bool) -> Result<Option<AgentRead<'_>>> {
        self.rows
            .get(name)
            .filter(|row| visible(row.agent.unwrap_or_default()))
            .map(|row| self.workspace.bind_agent_read(name, row.clone()))
            .transpose()
    }

    pub fn visible_reads(&self, visible: impl Fn(&str, AgentAccess) -> bool) -> Result<Vec<AgentRead<'_>>> {
        self.rows
            .iter()
            .filter(|(name, row)| visible(name, row.agent.unwrap_or_default()))
            .map(|(name, row)| self.workspace.bind_agent_read(name, row.clone()))
            .collect()
    }

    /// Decide whether a previously captured row may be published from this validated snapshot.
    pub fn visible_grant(
        &self,
        source: &AgentRead<'_>,
        visible: impl FnOnce(&str, AgentAccess) -> bool,
    ) -> Result<Option<AgentConnectionMetadata>, AgentRouteReadError> {
        if !std::ptr::eq(self.workspace.as_ref(), source.workspace) {
            return Ok(None);
        }
        source.grant_on_rows(&self.rows, visible)
    }
}

/// A store read failure is independent of route qualification and of the requested operation.
#[derive(Debug)]
pub enum AgentRouteReadError {
    Store(Error),
    Revision(Error),
    Operation(Error),
}

impl AgentRouteReadError {
    pub fn into_error(self) -> Error {
        match self {
            Self::Store(error) => crate::store::connection_store_failure(error),
            Self::Revision(error) | Self::Operation(error) => error,
        }
    }
}

/// The saved source shared by an agent read and its publication check, even if its alias is reassigned.
pub struct AgentRead<'a> {
    workspace: &'a Workspace,
    admission: AdmittedAgentRoute<crate::connection::SavedRoute>,
}

impl AgentRead<'_> {
    /// Metadata from the same raw row that supplied the route and grant.
    pub fn metadata(&self) -> AgentConnectionMetadata {
        let route = self.admission.route();
        AgentConnectionMetadata::new(route.name.clone(), route.stored.clone())
    }

    pub fn engine(&self) -> EngineId {
        self.admission.route().stored.engine.clone()
    }

    pub fn access(&self) -> AgentAccess {
        self.admission.route().stored.agent.unwrap_or_default()
    }

    pub fn environment(&self) -> Environment {
        self.admission.route().stored.environment
    }

    /// Fingerprint on the admitted route, before a queued audit write can outlive that route.
    pub fn audit_sql_fingerprint(&self, sql: &str) -> Option<String> {
        self.workspace.audit_sql_fingerprint(Some(&self.admission.route().stored), None, sql)
    }

    /// Seal the statement before a queued audit write can outlive the admitted connection.
    pub fn audit_statement(&self, sql: &str, indexes: &[String]) -> AuditStatement {
        let route = self.admission.route();
        self.workspace.prepare_audit_statement(
            Some(&route.name),
            Some(&route.stored),
            Some(sql),
            (!indexes.is_empty()).then_some(indexes),
        )
    }

    pub fn identity_masker(&self) -> crate::presentation::mask::IdentityMasker<'static> {
        self.workspace.identity_masker_for_route(self.admission.route())
    }

    /// A grant edit fences the old read. An offline operation may start again on
    /// the same saved connection, but may never carry its old report across the fence.
    pub fn is_grant_change_from(&self, original: &AgentRead<'_>) -> bool {
        let before = original.admission.route();
        let now = self.admission.route();
        if self.access() == original.access() || before.name != now.name {
            return false;
        }
        let mut expected = before.stored.clone();
        expected.agent = now.stored.agent;
        expected.generation.clone_from(&now.stored.generation);
        expected == now.stored
    }

    pub fn local_capture_route(&self) -> crate::LocalCaptureRoute<'_> {
        let route = self.admission.route();
        crate::LocalCaptureRoute { id: &route.stored.id, generation: &route.stored.generation }
    }

    pub fn local_capture_request<'a>(
        &self,
        observation_id: &'a str,
        analysis: crate::LocalCaptureAnalysisKind,
        operation: culprit_core::limits::OperationHandle,
    ) -> crate::AuthorizedLocalCaptureRequest<'a> {
        crate::AuthorizedLocalCaptureRequest {
            authority: self.capture_read_authority(),
            observation_id,
            analysis,
            operation,
        }
    }

    pub fn local_capture_scope_request(
        &self,
        operation: culprit_core::limits::OperationHandle,
    ) -> crate::AuthorizedLocalCaptureScope {
        crate::AuthorizedLocalCaptureScope { authority: self.capture_read_authority(), operation }
    }

    fn capture_read_authority(&self) -> crate::local_captures::CaptureReadAuthority {
        let route = self.admission.route();
        let captured = route.clone();
        let store = crate::store::Store::new(&self.workspace.paths);
        let check = std::sync::Arc::new(move || {
            let current = store.find_agent_route(&captured).ok().flatten();
            if current.is_some_and(|(name, row)| captured.matches_row(&name, &row)) {
                Ok(())
            } else {
                Err(crate::local_captures::denied_capture_scope(&captured.name))
            }
        });
        crate::local_captures::CaptureReadAuthority {
            alias: route.name.clone(),
            id: route.stored.id.clone(),
            generation: route.stored.generation.clone(),
            check,
            roster: self.workspace.roster.clone(),
            engine: route.stored.engine.clone(),
        }
    }

    fn reports_directory(&self) -> PathBuf {
        self.workspace.paths.reports_dir(&self.admission.route().stored.id)
    }

    /// The current owner metadata and grant come from the same store snapshot, even after a rename.
    pub fn current_connection(&self) -> Result<Option<crate::ConnectionInfo>> {
        self.workspace.connections().connection_by_id(&self.admission.route().stored.id)
    }

    /// Recheck the grant and exact route of the original connection before publishing.
    pub fn current_grant(&self) -> Result<Option<AgentConnectionMetadata>> {
        self.checked_current_grant().map_err(AgentRouteReadError::into_error)
    }

    pub fn checked_current_grant(&self) -> Result<Option<AgentConnectionMetadata>, AgentRouteReadError> {
        self.checked_current_grant_if(|_, _| true)
    }

    /// Apply the current visibility rule before deriving the surviving row's revision.
    pub fn checked_current_grant_if(
        &self,
        visible: impl FnOnce(&str, AgentAccess) -> bool,
    ) -> Result<Option<AgentConnectionMetadata>, AgentRouteReadError> {
        let _lock = private_fs::lock(&self.workspace.paths.connections_file())
            .map_err(|error| AgentRouteReadError::Store(Error::internal(error.to_string())))?;
        self.grant_on_current_route(visible)
    }

    fn grant_on_current_route(
        &self,
        visible: impl FnOnce(&str, AgentAccess) -> bool,
    ) -> Result<Option<AgentConnectionMetadata>, AgentRouteReadError> {
        let route = self.admission.route();
        // An operation may need more access than a valid route grants. Filtering such a row out
        // does not revoke the existing read. A missing row or a changed grant still fences it.
        let mut filtered_current_grant = false;
        let visible = |name: &str, access| {
            let accepted = visible(name, access);
            filtered_current_grant = !accepted && name == route.name && access == self.access();
            accepted
        };
        let current = match route.agent_requirement() {
            Some(required) => self
                .workspace
                .store
                .find_visible_granted_by_id_locked(&route.name, &route.stored.id, required, visible)
                .map_err(AgentRouteReadError::Store)?,
            None => self
                .workspace
                .store
                .find_by_id_locked(&route.stored.id)
                .map_err(AgentRouteReadError::Store)?
                .filter(|(name, row)| visible(name, row.agent.unwrap_or_default())),
        };
        let Some((name, row)) = current else {
            if !filtered_current_grant {
                self.workspace.store.retire_generation(&route.stored.generation).map_err(AgentRouteReadError::Store)?;
            }
            return Ok(None);
        };
        if !route.matches_row(&name, &row) {
            return Ok(None);
        }
        let revision = self.workspace.connections().revision_for(&name, &row).map_err(AgentRouteReadError::Revision)?;
        Ok((revision == route.revision).then(|| AgentConnectionMetadata::new(name, row)))
    }

    fn grant_on_rows(
        &self,
        rows: &BTreeMap<String, crate::store::StoredConnection>,
        visible: impl FnOnce(&str, AgentAccess) -> bool,
    ) -> Result<Option<AgentConnectionMetadata>, AgentRouteReadError> {
        let route = self.admission.route();
        let Some(row) = rows.get(&route.name).filter(|row| route.matches_row(&route.name, row)) else {
            return Ok(None);
        };
        if !visible(&route.name, row.agent.unwrap_or_default()) {
            return Ok(None);
        }
        let revision =
            self.workspace.connections().revision_for(&route.name, row).map_err(AgentRouteReadError::Revision)?;
        Ok((revision == route.revision).then(|| AgentConnectionMetadata::new(route.name.clone(), row.clone())))
    }

    fn require_visible_grant(&self) -> Result<()> {
        self.checked_current_grant_if(|_, access| access != AgentAccess::Off)
            .map_err(AgentRouteReadError::into_error)?
            .map(|_| ())
            .ok_or_else(|| crate::store::connection_not_found(&self.admission.route().name))
    }

    pub fn mark(&self, text: &str, at: Option<&str>, by: &str) -> Result<crate::marks::Mark> {
        self.checked_mark(text, at, by).map_err(AgentRouteReadError::into_error)
    }

    pub fn checked_mark(
        &self,
        text: &str,
        at: Option<&str>,
        by: &str,
    ) -> Result<crate::marks::Mark, AgentRouteReadError> {
        let _lock = private_fs::lock(&self.workspace.paths.connections_file())
            .map_err(|error| AgentRouteReadError::Store(Error::internal(error.to_string())))?;
        if self.grant_on_current_route(|_, access| access != AgentAccess::Off)?.is_none() {
            return Err(AgentRouteReadError::Operation(crate::store::connection_not_found(
                &self.admission.route().name,
            )));
        }
        crate::marks::add(&self.reports_directory(), text, at, by).map_err(AgentRouteReadError::Operation)
    }

    pub fn report(&self, window_minutes: Option<u32>, report_id: Option<&str>) -> Result<Option<Report>> {
        self.require_visible_grant()?;
        let route = self.admission.route();
        let result = self.workspace.reports().report_on(route, report_id, window_minutes, None);
        self.finish_visible_read(result)
    }

    pub fn select_report_finding(
        &self,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
        id: &str,
        missing: Error,
    ) -> Result<Option<(Report, usize)>> {
        let masker = self.identity_masker();
        let allows_original = self.access() == AgentAccess::Query;
        self.select_saved_report(window_minutes, report_id, |view| {
            view.finding_index_with_masker(id, allows_original, masker).ok_or(missing)
        })
    }

    pub fn select_report_query(
        &self,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
        id: &str,
        missing: Error,
        no_history: Error,
    ) -> Result<Option<(Report, ())>> {
        self.select_saved_report(window_minutes, report_id, |view| match view.contains_query(id) {
            Some(true) => Ok(()),
            Some(false) => Err(missing),
            None => Err(no_history),
        })
    }

    // Only the two pure selectors above run under the saved-route fence. An embedding callback must
    // never run while a writer is excluded, even when it never awaits.
    fn select_saved_report<T>(
        &self,
        window_minutes: Option<u32>,
        report_id: Option<&str>,
        select: impl FnOnce(crate::ReportSelection<'_>) -> Result<T>,
    ) -> Result<Option<(Report, T)>> {
        self.require_visible_grant()?;
        let route = self.admission.route();
        let routes = self.workspace.connections().durable_routes();
        let result = self.workspace.reports().select_from_route(route, window_minutes, report_id, |view| {
            #[cfg(test)]
            BEFORE_REPORT_SELECTION.with(|hook| {
                if let Some(hook) = hook.take() {
                    hook();
                }
            });
            let _current = routes.lock_current(route)?;
            #[cfg(test)]
            REPORT_SELECTIONS.with(|count| count.set(count.get() + 1));
            select(view)
        });
        self.finish_visible_read(result)
    }

    pub fn index_advice(&self) -> Result<culprit_core::IndexAdvice> {
        let report =
            self.report(None, None)?.ok_or_else(|| crate::reporting::no_saved_report(&self.admission.route().name))?;
        let roster = self.workspace.roster();
        let (engine, plans) = crate::reporting::scope(roster.require(&report.snapshot.server.engine)?, roster);
        culprit_core::analysis::index_advice_in(&report, engine, plans)
    }

    pub fn export_finding(
        &self,
        id: &str,
        format: culprit_core::export::ExportFormat,
        options: &culprit_core::export::ExportOptions,
    ) -> Result<culprit_core::export::ExportFile> {
        if !options.redact {
            self.require_query_grant()?;
        }
        let name = &self.admission.route().name;
        let public_id = self.access().selector_for_error(id);
        let missing = Error::not_found(t!("engine.share.no_finding", id = public_id, name = name))
            .with_hint(t!("engine.share.no_finding_hint", name = name));
        let (report, index) =
            self.select_report_finding(None, None, id, missing)?.ok_or_else(|| crate::share::not_scanned(name))?;
        let file = crate::share::finding_export(&report, self.workspace.roster(), index, format, options);
        // Publishing a rendered document still requires the exact route that admitted the read.
        self.finish_visible_read(file)
    }

    /// Scan only the database that supplied the agent grant. Its own query-log write can advance the grant.
    pub async fn scan(
        &self,
        options: &culprit_core::SnapshotOptions,
        observation: culprit_core::ProviderOperationObservation,
    ) -> Result<(Result<culprit_core::ProviderCall<Box<Report>>>, AgentRead<'_>)> {
        self.require_visible_grant()?;
        let (call, route) =
            self.workspace.scan_observation_and_route(self.admission.route(), options, None, None, observation).await?;
        let successor = self.workspace.bind_agent_route(route);
        successor.require_visible_grant()?;
        Ok((call.map(|call| call.map(|reports| reports.requested)), successor))
    }

    /// Re-scan and compare the latest report. The settled outcome, including a failed rescan,
    /// carries the exact grant that owned it after any query-log update, plus typed masked finding
    /// IDs computed from each matched finding's `Subject` for redacted publication.
    pub async fn verify(&self, ids: &[String]) -> Result<(Result<AgentVerification>, AgentRead<'_>)> {
        self.require_visible_grant()?;
        let allows_original = self.access() == AgentAccess::Query;
        let (verification, route) = Box::pin(self.workspace.verify_on(
            self.admission.route(),
            crate::VerifyOptions { finding_ids: ids, ..Default::default() },
            allows_original,
        ))
        .await?;
        let successor = self.workspace.bind_agent_route(route);
        successor.require_visible_grant()?;
        Ok((verification, successor))
    }

    pub async fn changes(&self, request: &crate::changes::ChangeRequest) -> Result<culprit_core::Changes> {
        self.require_visible_grant()?;
        let result = self.workspace.event_service().changes_on(self.admission.route(), request).await;
        self.finish_visible_read(result)
    }

    pub async fn events(&self, request: &crate::EventsRequest) -> Result<crate::EventLog> {
        self.require_visible_grant()?;
        let result = self.workspace.event_service().events_on(self.admission.route(), request).await;
        self.finish_visible_read(result)
    }

    pub async fn cloud_metrics(&self, request: &crate::EventsRequest) -> Result<culprit_core::CloudSignals> {
        self.require_visible_grant()?;
        let result = self.workspace.event_service().cloud_on(self.admission.route(), request).await;
        self.finish_visible_read(result)
    }

    pub async fn dashboard(&self, window_minutes: Option<u32>, live: bool) -> Result<culprit_core::Dashboard> {
        self.require_visible_grant()?;
        let result =
            self.workspace.execution_service().dashboard_on(self.admission.route(), window_minutes, live).await;
        self.finish_visible_read(result)
    }

    pub async fn query_plan(&self, query: &str, plan: Option<&str>) -> Result<culprit_core::Plan> {
        self.require_visible_grant()?;
        let result =
            self.workspace.execution_service().query_plan_at_on(self.admission.route(), query, plan, None).await;
        self.finish_visible_read(result).map(|(plan, _)| plan)
    }

    pub async fn last_actual_plan(&self, query: &str, plan: Option<&str>) -> Result<culprit_core::Plan> {
        self.require_visible_grant()?;
        let result = self.workspace.execution_service().last_actual_plan_on(self.admission.route(), query, plan).await;
        self.finish_visible_read(result)
    }

    pub async fn query_plan_for_display(&self, query: &str, plan: Option<&str>) -> Result<crate::PreparedPlan> {
        self.require_visible_grant()?;
        let result =
            self.workspace.execution_service().query_plan_for_display_on(self.admission.route(), query, plan).await;
        self.finish_visible_read(result)
    }

    pub async fn last_actual_plan_for_display(&self, query: &str, plan: Option<&str>) -> Result<crate::PreparedPlan> {
        self.require_visible_grant()?;
        let result = self
            .workspace
            .execution_service()
            .last_actual_plan_for_display_on(self.admission.route(), query, plan)
            .await;
        self.finish_visible_read(result)
    }

    pub async fn wait_sample(&self, seconds: u32) -> Result<culprit_core::WaitSample> {
        self.require_visible_grant()?;
        let result = self.workspace.execution_service().wait_sample_on(self.admission.route(), seconds).await;
        self.finish_visible_read(result)
    }

    pub async fn deadlocks(&self, since_hours: f64) -> Result<culprit_core::DeadlockReport> {
        self.require_visible_grant()?;
        let result = self.workspace.execution_service().deadlocks_on(self.admission.route(), since_hours).await;
        self.finish_visible_read(result)
    }

    fn finish_visible_read<T>(&self, result: Result<T>) -> Result<T> {
        self.require_visible_grant()?;
        result
    }

    /// Sample progress on the exact row that supplied the agent grant.
    pub async fn query_progress(&self, session: &str) -> Result<culprit_core::QueryProgress> {
        self.require_visible_grant()?;
        let progress =
            self.workspace.execution_service().query_progress_on(self.admission.route().clone(), session, true).await;
        self.require_visible_grant()?;
        progress
    }

    /// Compile on the same saved connection that supplied the admitted agent access.
    #[doc(hidden)]
    pub async fn explain_admitted(
        &self,
        sql: &str,
        indexes: &[String],
    ) -> Result<culprit_core::Plan, AgentReadFailure> {
        let execution = self.workspace.execution_service();
        self.admission
            .run_agent_error_route(async |route| {
                if indexes.is_empty() {
                    execution
                        .explain_on(&route.name, Some(route), sql, culprit_core::ExplainMode::Estimated, false)
                        .await
                } else {
                    execution.explain_hypothetical_on(&route.name, Some(route), sql, indexes).await
                }
            })
            .await
    }

    fn require_query_grant(&self) -> Result<()> {
        self.checked_current_grant_if(|_, access| access == AgentAccess::Query)
            .map_err(AgentRouteReadError::into_error)?
            .map(|_| ())
            .ok_or_else(|| crate::store::connection_not_found(&self.admission.route().name))
    }

    /// Ask about this exact admitted route and issue a one-use reader challenge on consent.
    pub async fn request_read_approval(
        &self,
        tool: &str,
        sql: &str,
        client: &str,
        timeout: Duration,
    ) -> Result<(ApprovalOutcome, Option<String>)> {
        self.require_query_grant()?;
        let route = self.admission.route();
        let outcome = self.workspace.request_approval_on(route, tool, sql, client, timeout).await?;
        if outcome != ApprovalOutcome::Approved {
            return Ok((outcome, None));
        }
        self.require_query_grant()?;
        let token = self.workspace.run_approvals.issue(route, &[sql.to_owned()])?;
        Ok((ApprovalOutcome::Approved, Some(token)))
    }

    /// Use the challenge on the same captured source. The native operation still requires read-only SQL.
    pub async fn run_approved_read(
        &self,
        sql: &str,
        limit: usize,
        token: &str,
    ) -> Result<culprit_core::ResultSet, AgentReadFailure> {
        let execution = self.workspace.execution_service();
        self.admission
            .run_agent_error_route(async |route| {
                self.require_query_grant()?;
                self.workspace.run_approvals.consume(route, token, sql)?;
                let mut read_route = route.clone();
                read_route.require_query();
                let result = execution.read_on(&read_route.name, Some(&read_route), sql, limit, false).await;
                self.require_query_grant()?;
                result
            })
            .await
    }

    pub async fn live(&self) -> Result<LiveState> {
        self.live_on_route(self.admission.route()).await
    }

    /// Keep the admitted grant with an MCP operation failure.
    #[doc(hidden)]
    pub async fn live_admitted(&self) -> Result<LiveState, AgentReadFailure> {
        self.admission.run_agent_error_route(async |route| self.live_on_route(route).await).await
    }

    async fn live_on_route(&self, route: &crate::connection::SavedRoute) -> Result<LiveState> {
        let execution = self.workspace.execution_service();
        execution.connections.require_current_route(route)?;
        let result = execution.live_at_agent_route(route).await;
        // An admission or provider error can arrive before the native read's final route check.
        if result.is_err() {
            execution.connections.require_current_route(route)?;
        }
        result
    }
}

impl Workspace {
    /// Decode and validate the store once for a tool call, before looking at any requested name.
    pub fn agent_connection_snapshot(self: &Arc<Self>) -> Result<AgentConnections> {
        let rows = self.store.snapshot_rows()?;
        Ok(AgentConnections { workspace: self.clone(), rows: Arc::new(rows) })
    }

    pub fn agent_read(&self, alias: &str) -> Result<AgentRead<'_>> {
        self.agent_read_if(alias, |_| true)?.ok_or_else(|| crate::store::connection_not_found(alias))
    }

    /// Select a saved row only if its raw grant is allowed. A miss or a refused grant has no route revision.
    pub fn agent_read_if(
        &self,
        alias: &str,
        visible: impl FnOnce(AgentAccess) -> bool,
    ) -> Result<Option<AgentRead<'_>>> {
        self.store
            .capture_agent_rows(|rows| {
                rows.get(alias)
                    .filter(|row| visible(row.agent.unwrap_or_default()))
                    .map(|_| alias.to_owned())
                    .into_iter()
                    .collect()
            })?
            .pop()
            .map(|(name, row)| self.bind_agent_read(&name, row))
            .transpose()
    }

    fn bind_agent_read(&self, alias: &str, row: crate::store::StoredConnection) -> Result<AgentRead<'_>> {
        let route = self.connections().agent_route_from(alias, row)?;
        Ok(self.bind_agent_route(route))
    }

    fn bind_agent_route(&self, route: crate::connection::SavedRoute) -> AgentRead<'_> {
        let query_granted = route.stored.agent == Some(AgentAccess::Query);
        AgentRead { workspace: self, admission: culprit_core::error::bind_agent_error_route(route, query_granted) }
    }

    /// Read saved agent metadata without selecting a profile or opening a provider.
    pub fn agent_connection_metadata(&self, name: &str) -> Result<AgentConnectionMetadata> {
        Ok(AgentConnectionMetadata::new(name.to_owned(), self.store.get(name)?))
    }

    /// Freeze each visible route after testing its grant on one validated store snapshot.
    pub fn visible_agent_reads(&self, visible: impl Fn(&str, AgentAccess) -> bool) -> Result<Vec<AgentRead<'_>>> {
        self.store
            .capture_agent_rows(|rows| {
                rows.iter()
                    .filter(|(name, row)| visible(name, row.agent.unwrap_or_default()))
                    .map(|(name, _)| name.clone())
                    .collect()
            })?
            .into_iter()
            .map(|(name, row)| self.bind_agent_read(&name, row))
            .collect()
    }

    /// List saved agent metadata without selecting profiles.
    pub fn agent_connections(&self) -> Result<Vec<AgentConnectionMetadata>> {
        Ok(self.store.list()?.into_iter().map(|(name, row)| AgentConnectionMetadata::new(name, row)).collect())
    }

    fn queue(&self) -> Queue {
        Queue { dir: self.paths.data.join("approvals") }
    }

    fn audit_file(&self) -> PathBuf {
        self.paths.data.join("audit.jsonl")
    }

    /// What coding agents may do with a saved connection (`stats` unless set).
    pub fn agent_access(&self, name: &str) -> Result<AgentAccess> {
        Ok(self.store.get(name)?.agent.unwrap_or_default())
    }

    pub fn set_agent_access(&self, name: &str, access: AgentAccess) -> Result<crate::ConnectionInfo> {
        self.store.update(name, |stored| stored.agent = (access != AgentAccess::default()).then_some(access))?;
        self.connections().get(name)
    }

    /// Queue `sql` for a person to approve in the desktop app and wait for the answer. Never runs anything itself.
    pub async fn request_approval(
        &self,
        connection: &str,
        tool: &str,
        sql: &str,
        client: &str,
        timeout: Duration,
    ) -> Result<ApprovalOutcome> {
        let route = self.connections().saved_route(connection)?;
        self.request_approval_on(&route, tool, sql, client, timeout).await
    }

    async fn request_approval_on(
        &self,
        route: &crate::connection::SavedRoute,
        tool: &str,
        sql: &str,
        client: &str,
        timeout: Duration,
    ) -> Result<ApprovalOutcome> {
        let connections = self.connections();
        connections.require_current_route(route)?;
        let connection = &route.name;
        let queue = self.queue();
        queue.ensure()?;
        queue.sweep();
        if !queue.app_running() {
            return Ok(ApprovalOutcome::AppNotRunning);
        }
        let id = new_id()?;
        let hash = approval_hash(connection, sql);
        let requested = now();
        let expires = requested + chrono::Duration::from_std(timeout).unwrap_or(chrono::Duration::seconds(60));
        let request = ApprovalRequest {
            id: id.clone(),
            connection: connection.to_string(),
            environment: route.stored.environment,
            tool: tool.to_string(),
            sql: sql.to_string(),
            hash: hash.clone(),
            client: client.to_string(),
            requested_at: rfc3339(requested),
            expires_at: rfc3339(expires),
        };
        queue.write(&queue.request(&id), &request)?;
        let mut published = PublishedApproval::new(&queue, &id);
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(decision) = queue.read::<Decision>(&queue.decision(&id)) {
                published.remove()?;
                return Ok(match (decision.approved, decision.id == id && decision.hash == hash) {
                    (true, true) => ApprovalOutcome::Approved,
                    (true, false) => ApprovalOutcome::Changed,
                    (false, _) => ApprovalOutcome::Denied,
                });
            }
            if Instant::now() >= deadline {
                published.remove()?;
                return Ok(ApprovalOutcome::TimedOut);
            }
            tokio::select! { biased;
                _ = crate::RequestOperation::current_cancelled() => {
                    published.remove()?;
                    return Err(culprit_core::telemetry::CollectionStop::Cancelled.error());
                }
                _ = tokio::time::sleep(POLL) => (),
            }
        }
    }

    /// Requests waiting for a person, oldest first. Calling this marks the desktop app as running.
    pub fn pending_approvals(&self) -> Result<Vec<ApprovalRequest>> {
        let queue = self.queue();
        queue.ensure()?;
        private_fs::write_atomic(&queue.heartbeat(), b"").map_err(|e| io_error(&queue.heartbeat(), e))?;
        queue.sweep();
        let mut pending = Vec::new();
        for entry in fs::read_dir(&queue.dir).map_err(|e| io_error(&queue.dir, e))?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".request.json").filter(|id| valid_id(id)) else { continue };
            if queue.decision(id).exists() {
                continue;
            }
            let Some(mut request) = queue.read::<ApprovalRequest>(&entry.path()) else { continue };
            if request.id != id || expired(&request.expires_at) {
                continue;
            }
            // Show the hash of what is actually on screen, not whatever the file claims.
            request.hash = approval_hash(&request.connection, &request.sql);
            pending.push(request);
        }
        pending.sort_by(|a, b| a.requested_at.cmp(&b.requested_at));
        Ok(pending)
    }

    /// Answer a pending request. `hash` is the one shown with the request; approving text that changed since is refused.
    pub fn decide_approval(&self, id: &str, hash: &str, approved: bool) -> Result<()> {
        if !valid_id(id) {
            return Err(Error::invalid(t!("engine.agent.not_a_request")));
        }
        let queue = self.queue();
        let _lock = queue.lock_decisions()?;
        let request: ApprovalRequest = queue
            .read(&queue.request(id))
            .filter(|r: &ApprovalRequest| !expired(&r.expires_at))
            .ok_or_else(|| Error::not_found(t!("engine.agent.no_longer_waiting")))?;
        let current = approval_hash(&request.connection, &request.sql);
        let approved_text = approved && current == hash;
        let decision =
            Decision { id: id.to_string(), hash: current, approved: approved_text, decided_at: rfc3339(now()) };
        queue.write(&queue.decision(id), &decision)?;
        if approved && !approved_text {
            return Err(Error::new(ErrorCode::PermissionDenied, t!("engine.agent.changed")));
        }
        Ok(())
    }

    fn audit_sql_fingerprint(
        &self,
        row: Option<&crate::store::StoredConnection>,
        alias: Option<&str>,
        sql: &str,
    ) -> Option<String> {
        use crate::redaction_ingress::RedactionIngress;
        let config = &self.paths.config;
        let store = self.secrets.as_ref();
        let ingress = match row {
            Some(row) => RedactionIngress::for_connection(config, store, row),
            None => RedactionIngress::for_unresolved_audit(config, store, alias),
        }
        .ok()?;
        Some(ingress.audit_sql_fingerprint(sql))
    }

    fn prepare_audit_statement(
        &self,
        alias: Option<&str>,
        saved: Option<&crate::store::StoredConnection>,
        sql: Option<&str>,
        indexes: Option<&[String]>,
    ) -> AuditStatement {
        let policy = saved.and_then(|row| self.roster.resolve(&row.engine).ok()).map(SqlDisclosure::redacted);
        let template = |raw: &str, limit| match policy {
            Some(owner) => bounded_audit_template(&owner.sql(raw), policy, limit),
            None => "…".into(),
        };
        AuditStatement {
            destination: self.audit_file(),
            connection: alias
                .map(|name| sanitize_audit_text(name, MAX_AUDIT_LABEL_CHARS, false))
                .filter(|name| !name.is_empty()),
            policy,
            sql: sql.map(|raw| template(raw, MAX_AUDIT_SQL_CHARS)),
            sql_len: sql.map(str::len),
            sql_fingerprint: sql.and_then(|raw| self.audit_sql_fingerprint(saved, alias, raw)),
            with_indexes: indexes.map(|indexes| {
                indexes.iter().take(MAX_AUDIT_INDEXES).map(|ddl| template(ddl, MAX_AUDIT_INDEX_CHARS)).collect()
            }),
        }
    }

    fn serialize_bounded_audit(&self, entry: &AuditEntry, statement: AuditStatement) -> Result<Vec<u8>> {
        if statement.destination != self.audit_file()
            || entry.ts.len() > MAX_AUDIT_TIMESTAMP_BYTES
            || chrono::DateTime::parse_from_rfc3339(&entry.ts).is_err()
        {
            return Err(culprit_core::EngineRefusal::InvalidSource.into());
        }
        let policy = statement.policy;
        let client = sanitize_audit_text(&entry.client, MAX_AUDIT_LABEL_CHARS, false);
        let mut sanitized = AuditEntry {
            ts: entry.ts.clone(),
            client: if client.is_empty() { "unknown client".into() } else { client },
            tool: sanitize_audit_text(&entry.tool, MAX_AUDIT_LABEL_CHARS, false),
            connection: statement.connection,
            outcome: entry.outcome,
            duration_ms: entry.duration_ms,
            sql: statement.sql,
            sql_len: statement.sql_len,
            sql_fingerprint: statement.sql_fingerprint,
            with_indexes: statement.with_indexes,
            message: entry
                .message
                .as_deref()
                .map(|message| sanitize_audit_text(message, MAX_AUDIT_MESSAGE_CHARS, true))
                .filter(|message| !message.is_empty()),
        };
        let encode = |row: &AuditEntry| -> Result<Vec<u8>> {
            let mut line = serde_json::to_vec(row).map_err(|e| Error::internal(e.to_string()))?;
            line.push(b'\n');
            Ok(line)
        };
        let mut line = encode(&sanitized)?;
        if line.len() <= MAX_AUDIT_ENTRY_BYTES {
            return Ok(line);
        }
        // Shrink optional templates while preserving exact `sql_len` and keyed `sql_fingerprint`.
        if let Some(indexes) = sanitized.with_indexes.as_mut() {
            for ddl in indexes.iter_mut() {
                *ddl = bounded_audit_template(ddl, policy, 128);
            }
            indexes.truncate(4);
            line = encode(&sanitized)?;
            if line.len() <= MAX_AUDIT_ENTRY_BYTES {
                return Ok(line);
            }
            sanitized.with_indexes = Some(vec!["…".into()]);
            line = encode(&sanitized)?;
            if line.len() <= MAX_AUDIT_ENTRY_BYTES {
                return Ok(line);
            }
        }
        for sql_cap in [1024usize, 256, 64, 0] {
            if let Some(sql) = sanitized.sql.as_deref() {
                sanitized.sql = Some(bounded_audit_template(sql, policy, sql_cap));
                line = encode(&sanitized)?;
                if line.len() <= MAX_AUDIT_ENTRY_BYTES {
                    return Ok(line);
                }
            }
        }
        if let Some(msg) = sanitized.message.as_deref() {
            sanitized.message = Some(truncate_audit_chars(msg, 128));
            line = encode(&sanitized)?;
        }
        if line.len() > MAX_AUDIT_ENTRY_BYTES {
            return Err(culprit_core::EngineRefusal::InvalidSource.into());
        }
        Ok(line)
    }

    /// Append a raw tool call. Statement metadata always comes from the supplied SQL and saved route.
    pub fn audit(&self, entry: &AuditEntry) -> Result<()> {
        let alias = entry.connection.as_deref();
        let saved = alias
            .filter(|_| entry.sql.is_some() || entry.with_indexes.is_some())
            .and_then(|name| self.store.get(name).ok());
        let statement =
            self.prepare_audit_statement(alias, saved.as_ref(), entry.sql.as_deref(), entry.with_indexes.as_deref());
        self.audit_with_statement(entry, statement)
    }

    /// Record the queued call under its original connection, even if its alias was reassigned.
    /// SQL, index templates and connection metadata are taken only from the sealed statement.
    pub fn audit_with_statement(&self, entry: &AuditEntry, statement: AuditStatement) -> Result<()> {
        let line = self.serialize_bounded_audit(entry, statement)?;
        let path = self.audit_file();
        private_fs::create_dir(&self.paths.data).map_err(|e| io_error(&self.paths.data, e))?;
        let _lock = private_fs::lock(&path).map_err(|e| io_error(&path, e))?;

        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(Error::new(ErrorCode::PermissionDenied, "Audit path is not a regular file"));
                }
                if meta.len().saturating_add(line.len() as u64) > AUDIT_ROTATE_BYTES {
                    let rotated = path.with_extension("jsonl.1");
                    match fs::symlink_metadata(&rotated) {
                        Ok(rot_meta) if !rot_meta.file_type().is_file() => {
                            return Err(Error::new(
                                ErrorCode::PermissionDenied,
                                "Audit rotation target is not a regular file",
                            ));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => return Err(io_error(&rotated, e)),
                    }
                    fs::rename(&path, &rotated).map_err(|e| io_error(&rotated, e))?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(&path, e)),
        }

        let mut options = fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = options.open(&path).map_err(|e| io_error(&path, e))?;
        let meta = file.metadata().map_err(|e| io_error(&path, e))?;
        if !meta.is_file() {
            return Err(Error::new(ErrorCode::PermissionDenied, "Audit file is not a regular file"));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(Error::new(ErrorCode::PermissionDenied, "Audit file is a reparse point"));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // SAFETY: geteuid takes no arguments and reads no caller-supplied memory.
            let owner = unsafe { libc::geteuid() };
            if meta.uid() != owner {
                return Err(Error::new(ErrorCode::PermissionDenied, "Audit file is not owned by the current user"));
            }
            if meta.mode() & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| io_error(&path, e))?;
            }
        }
        file.write_all(&line).and_then(|()| file.flush()).map_err(|e| io_error(&path, e))
    }

    /// The most recent `limit` audit entries, oldest first.
    pub fn audit_log(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let path = self.audit_file();
        let mut file = match private_fs::open_regular(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_error(&path, e)),
        };
        let len = file.metadata().map_err(|e| io_error(&path, e))?.len();
        let seeked = len > MAX_AUDIT_READ_BYTES;
        if seeked {
            file.seek(SeekFrom::Start(len - MAX_AUDIT_READ_BYTES)).map_err(|e| io_error(&path, e))?;
        }
        let mut reader = io::BufReader::new(file);
        let mut skipped_partial = !seeked;
        let mut entries = VecDeque::with_capacity(limit.min(256));
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader
                .by_ref()
                .take((MAX_AUDIT_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut line)
                .map_err(|e| io_error(&path, e))?;
            if read == 0 {
                break;
            }
            let oversized = line.len() > MAX_AUDIT_LINE_BYTES && !line.ends_with(b"\n");
            if oversized {
                // Drain the rest of the oversized line without buffering it.
                let mut discard = Vec::new();
                loop {
                    discard.clear();
                    let n =
                        reader.by_ref().take(4096).read_until(b'\n', &mut discard).map_err(|e| io_error(&path, e))?;
                    if n == 0 || discard.ends_with(b"\n") {
                        break;
                    }
                }
                skipped_partial = true;
                continue;
            }
            if !skipped_partial {
                skipped_partial = true;
                continue;
            }
            if let Ok(entry) = serde_json::from_slice::<AuditEntry>(&line) {
                if entries.len() == limit {
                    entries.pop_front();
                }
                entries.push_back(entry);
            }
        }
        Ok(entries.into_iter().collect())
    }
}

fn sanitize_audit_text(raw: &str, max_chars: usize, ellipsis: bool) -> String {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    if ellipsis { truncate_audit_chars(trimmed, max_chars) } else { trimmed.chars().take(max_chars).collect() }
}

fn truncate_audit_chars(raw: &str, max_chars: usize) -> String {
    let mut chars = raw.chars();
    let mut out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NewConnection;

    fn workspace(tag: &str) -> (Workspace, PathBuf) {
        let dir = std::env::temp_dir().join(format!("culprit-agent-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = Workspace::open_in(&dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        ws.connections()
            .add(NewConnection {
                name: "pg-demo".into(),
                input: "postgres://app@localhost:55432/shop".into(),
                ..Default::default()
            })
            .unwrap();
        (ws, dir)
    }

    #[test]
    fn access_defaults_to_stats_and_round_trips() {
        let (ws, dir) = workspace("access");
        assert_eq!(ws.agent_access("pg-demo").unwrap(), AgentAccess::Stats);
        assert_eq!(ws.set_agent_access("pg-demo", AgentAccess::Query).unwrap().agent_access, AgentAccess::Query);
        assert_eq!(ws.agent_access("pg-demo").unwrap(), AgentAccess::Query);
        ws.set_agent_access("pg-demo", AgentAccess::Stats).unwrap();
        let text = fs::read_to_string(dir.join("connections.toml")).unwrap();
        assert!(!text.contains("agent"), "the default is not written out");
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_moved_agent_route_has_one_refusal_before_native_work() {
        let (ws, dir) = workspace("moved-route");
        ws.set_agent_access("pg-demo", AgentAccess::Query).unwrap();
        let read = ws.agent_read("pg-demo").unwrap();
        let connections = ws.connections();
        let native = connections.saved_route("pg-demo").unwrap();
        ws.connections().rename("pg-demo", "original").unwrap();

        let vacant: Error = read.live().await.unwrap_err();
        assert_eq!(vacant.code, ErrorCode::NotFound);
        assert!(vacant.detail.is_none());
        assert_eq!(connections.require_current_route(&native).unwrap_err().code, ErrorCode::NotFound);

        ws.connections()
            .add(NewConnection {
                name: "pg-demo".into(),
                input: "postgres://app@localhost:55432/other".into(),
                ..Default::default()
            })
            .unwrap();
        ws.set_agent_access("pg-demo", AgentAccess::Off).unwrap();
        assert_eq!(read.current_connection().unwrap().unwrap().name, "original");
        let occupied: Error = read.live().await.unwrap_err();
        assert_eq!(serde_json::to_value(&vacant).unwrap(), serde_json::to_value(occupied).unwrap());
        let sql = "SELECT 1";
        let token = ws.run_approvals.issue(read.admission.route(), &[sql.to_owned()]).unwrap();
        for error in [
            read.explain_admitted("SELECT 1", &[]).await.unwrap_err(),
            read.explain_admitted("SELECT 1", &["CREATE INDEX ON shop.orders (id)".into()]).await.unwrap_err(),
            read.run_approved_read(sql, 1, &token).await.unwrap_err(),
        ] {
            assert_eq!(error.error().code, ErrorCode::NotFound);
            assert_eq!(error.error().message, vacant.message);
        }
        assert_eq!(
            connections.require_current_route(&native).unwrap_err().detail,
            Some(culprit_core::ErrorDetail::SessionActionChanged)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn approval_needs_the_app_and_binds_to_the_text() {
        let (ws, dir) = workspace("approval");
        let ws = std::sync::Arc::new(ws);
        let outcome = ws.request_approval("pg-demo", "run_query", "SELECT 1", "test", APPROVAL_TIMEOUT).await.unwrap();
        assert_eq!(outcome, ApprovalOutcome::AppNotRunning);

        // The app approves exactly what it shows.
        assert!(ws.pending_approvals().unwrap().is_empty());
        let app = {
            let ws = ws.clone();
            tokio::spawn(async move {
                loop {
                    if let Some(r) = ws.pending_approvals().unwrap().pop() {
                        assert_eq!((r.sql.as_str(), r.client.as_str()), ("SELECT 1", "test"));
                        ws.decide_approval(&r.id, &r.hash, true).unwrap();
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let outcome = ws.request_approval("pg-demo", "run_query", "SELECT 1", "test", APPROVAL_TIMEOUT).await.unwrap();
        app.await.unwrap();
        assert_eq!(outcome, ApprovalOutcome::Approved);

        // Someone rewrites the queued request; the person approves what they see, which is not what the agent sent.
        let tamper = {
            let ws = ws.clone();
            tokio::spawn(async move {
                loop {
                    let queue = ws.queue();
                    if let Some(mut r) = ws.pending_approvals().unwrap().pop() {
                        r.sql = "SELECT 2".into();
                        queue.write(&queue.request(&r.id), &r).unwrap();
                        let shown = ws.pending_approvals().unwrap().pop().unwrap();
                        ws.decide_approval(&shown.id, &shown.hash, true).unwrap();
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let outcome = ws.request_approval("pg-demo", "run_query", "SELECT 1", "test", APPROVAL_TIMEOUT).await.unwrap();
        tamper.await.unwrap();
        assert_eq!(outcome, ApprovalOutcome::Changed);

        // A stale hash from the UI is refused and recorded as a denial.
        let stale = {
            let ws = ws.clone();
            tokio::spawn(async move {
                loop {
                    if let Some(r) = ws.pending_approvals().unwrap().pop() {
                        assert!(ws.decide_approval(&r.id, &approval_hash("pg-demo", "SELECT 3"), true).is_err());
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let outcome = ws.request_approval("pg-demo", "run_query", "SELECT 1", "test", APPROVAL_TIMEOUT).await.unwrap();
        stale.await.unwrap();
        assert_eq!(outcome, ApprovalOutcome::Denied);

        // Nobody answers.
        ws.pending_approvals().unwrap();
        let outcome =
            ws.request_approval("pg-demo", "run_query", "SELECT 1", "test", Duration::from_millis(300)).await.unwrap();
        assert_eq!(outcome, ApprovalOutcome::TimedOut);
        assert!(ws.pending_approvals().unwrap().is_empty(), "a timed-out request leaves nothing behind");

        assert!(ws.decide_approval("../../etc/passwd", "x", true).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn audit_appends_privately() {
        let (ws, dir) = workspace("audit");
        let raw_sql = "SELECT id FROM orders WHERE secret = 'audit-workspace-canary' AND n = 77711";
        for (i, tool) in ["findings", "run_query"].into_iter().enumerate() {
            ws.audit(&AuditEntry {
                ts: rfc3339(now()),
                client: "test".into(),
                tool: tool.into(),
                connection: Some("pg-demo".into()),
                outcome: AuditOutcome::Ok,
                duration_ms: i as f64,
                sql: (tool == "run_query").then(|| raw_sql.into()),
                sql_len: None,
                sql_fingerprint: None,
                with_indexes: None,
                message: None,
            })
            .unwrap();
        }
        let log = ws.audit_log(10).unwrap();
        assert_eq!(log.iter().map(|e| e.tool.as_str()).collect::<Vec<_>>(), ["findings", "run_query"]);
        let latest = &ws.audit_log(1).unwrap()[0];
        assert_eq!(latest.sql.as_deref(), Some("SELECT id FROM orders WHERE secret = '?' AND n = ?"));
        assert_eq!(latest.sql_len, Some(raw_sql.len()));
        assert!(latest.sql_fingerprint.is_none(), "unprovisioned workspace must not emit an unsalted hash");
        let raw_file = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(!raw_file.contains("audit-workspace-canary") && !raw_file.contains("77711"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("audit.jsonl")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_store_refusals_append_once_per_call_to_a_fresh_audit_log() {
        const CLIENTS: usize = 4;
        let root = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        for round in 0..32 {
            let home = root.path().join(round.to_string());
            private_fs::create_dir(&home).unwrap();
            fs::write(home.join("connections.toml"), b"[private-fixture").unwrap();
            let ws = Arc::new(Workspace::open_in(&home, roster.clone()));
            let ready = std::sync::Barrier::new(CLIENTS);
            std::thread::scope(|scope| {
                for id in 0..CLIENTS {
                    let ws = &ws;
                    let ready = &ready;
                    scope.spawn(move || {
                        let refused = ws.agent_connection_snapshot().is_err();
                        let entry = AuditEntry {
                            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                            client: id.to_string(),
                            tool: "findings".into(),
                            connection: None,
                            outcome: AuditOutcome::Error,
                            duration_ms: 0.1,
                            sql: None,
                            sql_len: None,
                            sql_fingerprint: None,
                            with_indexes: None,
                            message: Some("internal".into()),
                        };
                        ready.wait();
                        assert!(refused);
                        ws.audit(&entry).unwrap_or_else(|error| {
                            panic!(
                                "audit {round}/{id}: {error:?}; {:?}",
                                culprit_core::error::local_operation_error_detail(&error)
                            );
                        });
                    });
                }
            });
            let mut clients: Vec<_> =
                ws.audit_log(CLIENTS + 1).unwrap().into_iter().map(|entry| entry.client).collect();
            clients.sort();
            assert_eq!(clients, ["0", "1", "2", "3"]);
        }
    }

    #[test]
    fn raw_audit_rederives_metadata_and_never_clips_inside_sql_identifiers() {
        let (ws, dir) = workspace("bounded-audit");
        let crossing_name = r#""SPLIT_NAME with spaces""#;
        let crosses = |prefix: &str, cap: usize| {
            let columns = "a, ".repeat((cap - prefix.len() - 13) / 3);
            format!("{prefix}{columns}{crossing_name}")
        };
        let sql = crosses("SELECT ", MAX_AUDIT_SQL_CHARS);
        let index = format!("{})", crosses("CREATE INDEX ix ON orders (", MAX_AUDIT_INDEX_CHARS));
        let mut entry = AuditEntry {
            ts: rfc3339(now()),
            client: "test".into(),
            tool: "explain".into(),
            connection: Some("pg-demo".into()),
            outcome: AuditOutcome::Ok,
            duration_ms: 1.0,
            sql: Some(sql.clone()),
            sql_len: Some(1),
            sql_fingerprint: Some("FORGED_FINGERPRINT".into()),
            with_indexes: Some(vec![index]),
            message: None,
        };
        ws.audit(&entry).unwrap();
        let row = ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(row.sql_len, Some(sql.len()));
        assert!(row.sql_fingerprint.is_none(), "this workspace has no key");
        let template = row.sql.unwrap();
        assert!(template.starts_with("SELECT ") && template.ends_with('…'));
        assert!(template.chars().count() <= MAX_AUDIT_SQL_CHARS);
        let indexes = row.with_indexes.unwrap();
        assert!(indexes[0].starts_with("CREATE INDEX ") && indexes[0].ends_with('…'));
        assert!(indexes[0].chars().count() <= MAX_AUDIT_INDEX_CHARS);
        entry.sql = None;
        entry.with_indexes = None;
        ws.audit(&entry).unwrap();
        let row = ws.audit_log(1).unwrap().pop().unwrap();
        assert!(row.sql_len.is_none() && row.sql_fingerprint.is_none());
        entry.ts = "x".repeat(MAX_AUDIT_ENTRY_BYTES + 1);
        assert!(ws.audit(&entry).is_err());
        assert_eq!(ws.audit_log(10).unwrap().len(), 2);
        let disk = fs::read_to_string(ws.audit_file()).unwrap();
        assert!(!disk.contains("SPLIT_NAME") && !disk.contains("FORGED_FINGERPRINT"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn queued_audit_arguments_belong_to_the_original_admitted_route() {
        let (ws, dir) = workspace("queued-audit");
        let source = ws.agent_read("pg-demo").unwrap();
        let sql = "SELECT 'PRIVATE_STATEMENT'";
        let ddl = "CREATE INDEX ix ON orders (id) WHERE secret = 'PRIVATE_INDEX'";
        let admitted = source.audit_statement(sql, &[ddl.into()]);
        let foreign = source.audit_statement(sql, &[]);
        let entry = AuditEntry {
            ts: rfc3339(now()),
            client: "test".into(),
            tool: "explain".into(),
            connection: Some("pg-demo".into()),
            outcome: AuditOutcome::Ok,
            duration_ms: 1.0,
            sql: Some("FORGED_SQL".into()),
            sql_len: Some(0),
            sql_fingerprint: Some("FORGED_FINGERPRINT".into()),
            with_indexes: Some(vec!["FORGED_DDL".into()]),
            message: None,
        };
        let (other, second) = workspace("foreign-audit");
        assert!(other.audit_with_statement(&entry, foreign).is_err());
        assert!(!other.audit_file().exists());
        ws.connections().rename("pg-demo", "renamed").unwrap();
        ws.audit_with_statement(&entry, admitted).unwrap();
        let row = ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(row.connection.as_deref(), Some("pg-demo"));
        assert_eq!(row.sql.as_deref(), Some("SELECT '?'"));
        assert_eq!(row.sql_len, Some(sql.len()));
        assert!(row.sql_fingerprint.is_none());
        assert_eq!(row.with_indexes.unwrap(), ["CREATE INDEX ix ON orders (id) WHERE secret = '?'"]);
        let disk = fs::read_to_string(ws.audit_file()).unwrap();
        assert!(!disk.contains("PRIVATE_") && !disk.contains("FORGED_"));
        let _ = fs::remove_dir_all(second);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn audit_records_keyed_fingerprint_per_workspace_without_raw_literals() {
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
        let root_a = std::env::temp_dir().join(format!("culprit-audit-keyed-a-{}", std::process::id()));
        let root_b = std::env::temp_dir().join(format!("culprit-audit-keyed-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root_a);
        let _ = fs::remove_dir_all(&root_b);
        let ws_a =
            Workspace::create_in(&root_a, roster.clone(), std::sync::Arc::new(crate::secrets::Memory::default()))
                .unwrap();
        let ws_b =
            Workspace::create_in(&root_b, roster, std::sync::Arc::new(crate::secrets::Memory::default())).unwrap();
        for ws in [&ws_a, &ws_b] {
            ws.connections()
                .add(NewConnection {
                    name: "pg-demo".into(),
                    input: "postgres://app@localhost:55432/shop".into(),
                    ..Default::default()
                })
                .unwrap();
        }
        let raw_sql = "SELECT id FROM orders WHERE token = 'keyed-audit-canary'";
        let entry = AuditEntry {
            ts: rfc3339(now()),
            client: "test".into(),
            tool: "explain".into(),
            connection: Some("pg-demo".into()),
            outcome: AuditOutcome::Ok,
            duration_ms: 1.0,
            sql: Some(raw_sql.into()),
            sql_len: None,
            sql_fingerprint: None,
            with_indexes: None,
            message: None,
        };
        ws_a.audit(&entry).unwrap();
        ws_b.audit(&entry).unwrap();
        let row_a = &ws_a.audit_log(1).unwrap()[0];
        let row_b = &ws_b.audit_log(1).unwrap()[0];
        assert_eq!(row_a.sql_len, Some(raw_sql.len()));
        let fp_a = row_a.sql_fingerprint.as_deref().expect("keyed fingerprint from ingress");
        let fp_b = row_b.sql_fingerprint.as_deref().expect("keyed fingerprint from ingress");
        assert!(fp_a.starts_with("redacted-") && fp_b.starts_with("redacted-"));
        assert_ne!(fp_a, fp_b, "fingerprint must be keyed per workspace, not an unsalted hash");
        assert!(!fs::read_to_string(root_a.join("audit.jsonl")).unwrap().contains("keyed-audit-canary"));
        let _ = fs::remove_dir_all(root_a);
        let _ = fs::remove_dir_all(root_b);
    }

    #[test]
    fn audit_refuses_symlinks_tightens_mode_bounds_fields_and_fails_closed_without_connection_grammar() {
        let dir = tempfile::tempdir().unwrap();
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_roster());
        let ws =
            Workspace::create_in(dir.path().join("ws"), roster, std::sync::Arc::new(crate::secrets::Memory::default()))
                .unwrap();
        ws.connections()
            .add(NewConnection {
                name: "pg-demo".into(),
                input: "postgres://app@localhost:55432/shop".into(),
                ..Default::default()
            })
            .unwrap();

        // 1. Unknown connection must fail closed ("…"), NEVER fall back to Postgres grammar (which preserves "...").
        let unknown_sql = r#"SELECT * FROM orders WHERE token = "SECRET_DOUBLE_QUOTED_CANARY""#;
        let unknown_index = r#"CREATE INDEX ix ON orders (c) WHERE note = "SECRET_IDX_CANARY""#;
        ws.audit(&AuditEntry {
            ts: rfc3339(now()),
            client: format!("evil\nclient\u{1b}[31m{}", "C".repeat(500)),
            tool: format!("evil\ttool\r{}", "T".repeat(500)),
            connection: Some("nonexistent-connection".into()),
            outcome: AuditOutcome::Error,
            duration_ms: 1.0,
            sql: Some(unknown_sql.into()),
            sql_len: None,
            sql_fingerprint: None,
            with_indexes: Some(vec![unknown_index.into()]),
            message: Some(format!("err\nmsg{}", "M".repeat(2000))),
        })
        .unwrap();
        let raw = fs::read_to_string(ws.audit_file()).unwrap();
        assert!(!raw.contains("SECRET_DOUBLE_QUOTED_CANARY"), "unknown connection leaked double-quoted literal: {raw}");
        assert!(!raw.contains("SECRET_IDX_CANARY"), "unknown connection leaked index literal: {raw}");
        let row = ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(row.sql.as_deref(), Some("…"));
        assert_eq!(row.with_indexes.as_deref(), Some(&["…".to_string()][..]));
        assert_eq!(row.sql_len, Some(unknown_sql.len()));
        assert!(row.sql_fingerprint.as_deref().is_some_and(|fp| fp.starts_with("redacted-")));
        assert!(!row.client.chars().any(char::is_control) && row.client.chars().count() <= 128);
        assert!(!row.tool.chars().any(char::is_control) && row.tool.chars().count() <= 128);
        assert!(!row.message.as_deref().unwrap_or("").chars().any(char::is_control));
        assert!(row.message.as_deref().unwrap_or("").chars().count() <= 513);

        // 2. Oversized SQL is capped in the serialized entry while keeping exact sql_len and fingerprint.
        let huge_sql = format!("SELECT '{}' AS {}", "secret-val", "a".repeat(20_000));
        ws.audit(&AuditEntry {
            ts: rfc3339(now()),
            client: "ok-client".into(),
            tool: "explain".into(),
            connection: Some("pg-demo".into()),
            outcome: AuditOutcome::Ok,
            duration_ms: 2.0,
            sql: Some(huge_sql.clone()),
            sql_len: None,
            sql_fingerprint: None,
            with_indexes: None,
            message: None,
        })
        .unwrap();
        let last_line = fs::read_to_string(ws.audit_file()).unwrap().lines().last().unwrap().to_owned();
        assert!(last_line.len() <= 8 * 1024, "serialized audit line exceeded 8 KiB cap: {}", last_line.len());
        let latest = ws.audit_log(1).unwrap().pop().unwrap();
        assert_eq!(latest.sql_len, Some(huge_sql.len()));
        assert!(latest.sql_fingerprint.as_deref().is_some_and(|fp| fp.starts_with("redacted-")));

        // 3. Pre-existing loose permissions are tightened back to 0o600, and symlinks are refused on write & read.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            fs::set_permissions(ws.audit_file(), fs::Permissions::from_mode(0o644)).unwrap();
            ws.audit(&AuditEntry {
                ts: rfc3339(now()),
                client: "tighten".into(),
                tool: "findings".into(),
                connection: None,
                outcome: AuditOutcome::Ok,
                duration_ms: 0.5,
                sql: None,
                sql_len: None,
                sql_fingerprint: None,
                with_indexes: None,
                message: None,
            })
            .unwrap();
            let mode = fs::symlink_metadata(ws.audit_file()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pre-existing loose audit file permissions must be tightened to 0600");

            // Symlink at audit.jsonl must be refused by both audit() and audit_log().
            let victim = dir.path().join("victim.txt");
            fs::write(&victim, b"untouched").unwrap();
            fs::remove_file(ws.audit_file()).unwrap();
            symlink(&victim, ws.audit_file()).unwrap();
            assert!(
                ws.audit(&AuditEntry {
                    ts: rfc3339(now()),
                    client: "symlink-test".into(),
                    tool: "findings".into(),
                    connection: None,
                    outcome: AuditOutcome::Ok,
                    duration_ms: 0.1,
                    sql: None,
                    sql_len: None,
                    sql_fingerprint: None,
                    with_indexes: None,
                    message: None,
                })
                .is_err(),
                "audit() must refuse a symlink at audit.jsonl"
            );
            assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
            assert!(ws.audit_log(10).is_err(), "audit_log() must refuse a symlink at audit.jsonl");
        }
    }

    // What the person answering in the app reads, word for word: its messages come from locales/en.json.
    #[test]
    fn answers_that_cannot_be_kept_say_why_in_english() {
        let (ws, dir) = workspace("english");
        assert_eq!(
            ws.decide_approval("../../etc/passwd", "x", true).unwrap_err().message,
            "Not an approval request id"
        );
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            ws.decide_approval(id, "x", true).unwrap_err().message,
            "This request is no longer waiting; the agent stopped waiting for it"
        );
        let queue = ws.queue();
        queue.ensure().unwrap();
        let request = ApprovalRequest {
            id: id.into(),
            connection: "pg-demo".into(),
            environment: Environment::Production,
            tool: "run_query".into(),
            sql: "SELECT 1".into(),
            hash: approval_hash("pg-demo", "SELECT 1"),
            client: "test".into(),
            requested_at: rfc3339(now()),
            expires_at: rfc3339(now() + chrono::Duration::seconds(60)),
        };
        queue.write(&queue.request(id), &request).unwrap();
        let e = ws.decide_approval(id, &approval_hash("pg-demo", "SELECT 2"), true).unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            (ErrorCode::PermissionDenied, "The statement changed after it was shown, so it was denied")
        );
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <AgentAccess as ts_rs::TS>::export(&config).unwrap();
        <ApprovalRequest as ts_rs::TS>::export(&config).unwrap();
        <ApprovalOutcome as ts_rs::TS>::export(&config).unwrap();
        <AuditOutcome as ts_rs::TS>::export(&config).unwrap();
        <AuditEntry as ts_rs::TS>::export(&config).unwrap();
    }
}
