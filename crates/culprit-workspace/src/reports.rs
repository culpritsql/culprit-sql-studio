//! Reports on disk, one JSON file per scan: `<data>/reports/<connection>/<snapshot id>.json`, plus
//! `<snapshot id>.counters.json` with the running totals that trends for cumulative sources are built from.

use std::fs;
use std::path::{Path, PathBuf};

use culprit_core::Report;
use culprit_model::{
    EngineId, EngineOwners, EngineRefusal, Roster,
    error::{Error, Result},
    window::window_label,
};

use crate::private_fs;
use culprit_checks::history::trends::Counters;
use culprit_core::analysis::history::{Preparation, recorded_counters};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[cfg(test)]
mod compilation;
mod history;
mod latest;
mod storage;
pub use history::{HistoryReadCounts, SavedHistory};
pub(crate) use latest::for_connection as latest_for_connection;

mod display;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod fixtures;
pub use display::{DisplayReport, display};

/// Check the actual client wire, including tag selection and the absence of stale flat fields.
#[cfg(any(test, feature = "test-support"))]
pub fn displayed_detail<'a>(wire: &'a serde_json::Value, family: &str, id: &str) -> Option<&'a serde_json::Value> {
    assert!(wire.get(id).is_none(), "unexpected legacy {id} field");
    let sections = wire["sections"].as_array().expect("typed report section list");
    // An engine's own report says first whose it is.
    let report = |section: &'a serde_json::Value| {
        if section["kind"] == "engine" { &section["detail"]["report"] } else { &section["detail"] }
    };
    let mut matching = sections.iter().filter(|section| section["header"]["id"] == id || report(section)["kind"] == id);
    let section = matching.next()?;
    assert!(matching.next().is_none(), "duplicate {id} section");
    assert_eq!(section["kind"], family);
    assert_eq!(section["header"]["id"], id);
    assert_eq!(report(section)["kind"], id);
    Some(report(section).get("body").expect("tagged section body"))
}

/// Only private sidecars carry a route hint. Replay still checks the report itself.
#[derive(Serialize, Deserialize)]
struct StoredSummary {
    #[serde(flatten)]
    summary: ReportSummary,
    #[serde(default, rename = "_culprit_owner", skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct ReportSummary {
    /// The format of the report it points to ([`culprit_core::SNAPSHOT_FORMAT`]). A summary without it, or with
    /// another, points to a report another version saved, which this one doesn't read: it is passed over as if absent.
    pub format: u32,
    pub id: String,
    pub taken_at: String,
    pub opportunities: u32,
    pub headline: String,
    /// The scan's window in minutes; `None` for a scan taken without options.
    pub window_minutes: Option<u32>,
    /// Exact requested source population. Automatic source selection remains in the default cache namespace.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub workload_population: Option<culprit_model::identity::NativeIdentity>,
    /// The server as the scan saw it ("MariaDB 11.8.9"), so a list of connections can tell MariaDB from MySQL.
    pub product: Option<String>,
    /// Why the scan has no query history ("Query Store is OFF on this database."); `None` when it has one.
    pub no_workload: Option<String>,
    #[serde(default)]
    pub takeaway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub headline_message: Option<culprit_model::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub takeaway_message: Option<culprit_model::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub no_workload_message: Option<culprit_model::i18n::Message>,
}

impl ReportSummary {
    fn render_messages(&mut self) {
        if let Some(message) = &self.no_workload_message {
            self.no_workload = Some(message.render());
        }
        if let Some(message) = &self.headline_message {
            self.headline = message.render();
        }
        if let Some(message) = &self.takeaway_message {
            self.takeaway = Some(message.render());
        }
    }

    fn for_storage(&self) -> Self {
        let mut stored = self.clone();
        if stored.no_workload_message.is_some() {
            stored.no_workload = None;
        }
        if stored.headline_message.is_some() {
            stored.headline.clear();
        }
        if stored.takeaway_message.is_some() {
            stored.takeaway = None;
        }
        stored
    }
}

/// The pointer to the latest scan with a window (`latest-7d.json`, `latest-6h.json`), or to the latest of any.
fn summary_path(dir: &Path, window_minutes: Option<u32>) -> PathBuf {
    match window_minutes {
        Some(minutes) => dir.join(format!("latest-{}.json", window_label(minutes))),
        None => dir.join("latest.json"),
    }
}

fn selected_summary_path(
    dir: &Path,
    window_minutes: Option<u32>,
    population: Option<&culprit_model::identity::NativeIdentity>,
) -> Result<PathBuf> {
    let Some(population) = population else { return Ok(summary_path(dir, window_minutes)) };
    let key = population_key(population)?;
    let window = window_minutes.map(window_label).unwrap_or_else(|| "any".into());
    Ok(dir.join(format!("latest-{window}-population-{key}.json")))
}

/// The complete source-owned identity determines filenames; native IDs are never interpolated into paths.
pub(crate) fn population_key(population: &culprit_model::identity::NativeIdentity) -> Result<String> {
    if !population.is_valid() {
        return Err(culprit_model::error_detail::CollectionStop::InvalidPage.error());
    }
    let encoded = serde_json::to_vec(population).map_err(|error| Error::internal(error.to_string()))?;
    Ok(culprit_model::plan::digest(&encoded))
}

fn summary_of(report: &Report) -> ReportSummary {
    ReportSummary {
        format: report.snapshot.format,
        id: report.snapshot.id.clone(),
        taken_at: report.snapshot.taken_at.clone(),
        opportunities: report.summary.opportunities,
        headline: report.summary.headline.clone(),
        window_minutes: report.snapshot.options.as_ref().map(|o| o.window_in_minutes()),
        workload_population: report.snapshot.options.as_ref().and_then(|options| options.workload_population.clone()),
        product: Some(report.snapshot.server.product.clone()),
        no_workload: report.snapshot.no_workload_reason(),
        takeaway: report.summary.takeaway.clone(),
        headline_message: report.summary.headline_message.clone(),
        takeaway_message: report.summary.takeaway_message.clone(),
        no_workload_message: report.snapshot.no_workload_message(),
    }
}

pub(crate) fn report_route(row: &crate::store::StoredConnection) -> Result<String> {
    let identity = (&row.id, &row.engine, &row.host, row.port, &row.database, &row.user, &row.ssh);
    let bytes = serde_json::to_vec(&identity).map_err(|error| Error::internal(error.to_string()))?;
    Ok(culprit_model::plan::digest(&bytes))
}

/// Trusted embeddings can publish an already-collected report to a named saved source.
pub fn save_for_connection(workspace: &crate::Workspace, name: &str, report: &Report) -> Result<()> {
    let connections = workspace.connections();
    let selected = connections.select(name)?;
    save_for_selected_connection(workspace, &selected, report)
}

pub fn save_for_selected_connection(
    workspace: &crate::Workspace,
    connection: &crate::SelectedConnection<'_>,
    report: &Report,
) -> Result<()> {
    let route = connection.route()?;
    let routes = workspace.connections().durable_routes();
    let _current = routes.lock_current(&route)?;
    save_owned(&workspace.paths().reports_dir(&route.stored.id), report, &route.stored)
}

pub(crate) fn save_owned(dir: &Path, report: &Report, row: &crate::store::StoredConnection) -> Result<()> {
    if report.snapshot.server.engine != row.engine {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    save_report(dir, report, Some(report_route(row)?))
}

pub fn save(dir: &Path, report: &Report) -> Result<()> {
    save_report(dir, report, None)
}

fn save_report(dir: &Path, report: &Report, route: Option<String>) -> Result<()> {
    let path = report_path(dir, &report.snapshot.id)?;
    let summary = summary_of(report);
    let population = summary.workload_population.as_ref();
    let any_path = selected_summary_path(dir, None, population)?;
    let window_path =
        summary.window_minutes.map(|minutes| selected_summary_path(dir, Some(minutes), population)).transpose()?;
    private_fs::create_dir(dir).map_err(|e| crate::private_fs::io_error(dir, e))?;
    let json = storage::encode(report, route.as_deref()).map_err(|e| Error::internal(e.to_string()))?;
    let latest = dir.join("latest.json");
    let _lock = private_fs::lock(&latest).map_err(|error| private_fs::io_error(&latest, error))?;
    crate::RequestOperation::begin_commit()?;
    // The report and its private route provenance commit in the same rename.
    crate::RequestOperation::record_result(write_atomic(&path, &json), crate::EffectReceipt::PartialReport)?;
    if let Some(counters) = recorded_counters(&report.snapshot) {
        let json = serde_json::to_vec(&counters).map_err(|e| Error::internal(e.to_string()))?;
        write_atomic(&path.with_extension("counters.json"), &json)?;
    }
    let pointer = StoredSummary { summary: summary.for_storage(), owner: route };
    let json = serde_json::to_vec_pretty(&pointer).map_err(|e| Error::internal(e.to_string()))?;
    write_atomic(&path.with_extension("summary.json"), &json)?;
    // A missing or unreadable cache entry cannot establish a later scan for this owner.
    let can_publish = |window| {
        latest::selected(dir, window, population, pointer.owner.as_deref())
            .ok()
            .flatten()
            .is_none_or(|old| may_replace_latest(&old, &summary))
    };
    if can_publish(None) {
        write_atomic(&any_path, &json)?;
    }
    if let Some((minutes, path)) = summary.window_minutes.zip(window_path)
        && can_publish(Some(minutes))
    {
        write_atomic(&path, &json)?;
    }
    crate::RequestOperation::report_indexed();
    Ok(())
}

/// Native scan IDs can carry milliseconds omitted from a whole-second observation.
/// A different second or an explicit subsecond observation always wins over the locator.
fn scan_time(taken_at: &str, id: Option<&str>) -> Option<chrono::DateTime<chrono::Utc>> {
    let at = culprit_model::parse_utc_instant(taken_at).ok()?;
    if at.timestamp_subsec_nanos() == 0
        && let Some(locator) = id.and_then(locator_time)
        && locator.timestamp() == at.timestamp()
    {
        return Some(locator);
    }
    Some(at)
}

fn locator_time(id: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let timestamp = match id.split_once("-population-") {
        Some((timestamp, key)) if culprit_model::valid_digest(key) => timestamp,
        Some(_) => return None,
        None => id,
    };
    id_time(timestamp)
}

/// The time a scan writes as its ID.
fn id_time(id: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if id.len() > "YYYYMMDDTHHMMSS.123456789Z".len() {
        return None;
    }
    let time = chrono::NaiveDateTime::parse_from_str(id, "%Y%m%dT%H%M%S%.fZ").ok()?;
    Some(time.and_utc())
}

fn may_replace_latest(old: &ReportSummary, new: &ReportSummary) -> bool {
    // A timestamp that doesn't parse can't establish an ordering: the last writer wins.
    scan_time(&old.taken_at, Some(&old.id))
        .zip(scan_time(&new.taken_at, Some(&new.id)))
        .is_none_or(|(old, new)| old <= new)
}

// A report can contain a full acquired snapshot, plans and its derived findings. Apply the
// same envelope to explicit reads, saved replay, and writes so a saved report can be re-opened.
const MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;

fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    private_fs::read_regular_bounded(path, MAX_REPORT_BYTES)
}

/// One file that somebody saved. It can be the copy of a reader without the originals. The names that are withheld in it
/// belong to this file, so nobody gets its content without saying so.
pub(crate) struct SavedFile {
    bytes: Vec<u8>,
    copy: culprit_model::SavedCopy,
}

impl SavedFile {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let bytes = read_file(path).map_err(|error| {
            let code = match error.kind() {
                std::io::ErrorKind::NotFound => culprit_model::error::ErrorCode::NotFound,
                _ => culprit_model::error::ErrorCode::InvalidInput,
            };
            Error::file(code, path, &error)
        })?;
        Ok(Self { copy: culprit_model::SavedCopy::of(&bytes), bytes })
    }

    pub(crate) fn read<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
        self.copy.read(|| read(&self.bytes))
    }

    /// Its JSON, for a reader that looks at it before it decodes it.
    fn document(&self, path: &Path) -> Result<SavedDocument> {
        let value =
            crate::json::read_unique(&self.bytes).map_err(|error| malformed_report(path, &self.bytes, &error))?;
        Ok(SavedDocument { value, copy: self.copy })
    }
}

/// The JSON of a [`SavedFile`].
#[derive(Debug)]
pub(crate) struct SavedDocument {
    pub(crate) value: serde_json::Value,
    copy: culprit_model::SavedCopy,
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        return Err(private_fs::io_error(path, std::io::ErrorKind::FileTooLarge.into()));
    }
    #[cfg(test)]
    if FAIL_REPORT_WRITE.with(|failure| failure.borrow().as_deref() == Some(path)) {
        return Err(Error::internal("fixture report write failed"));
    }
    private_fs::write_atomic(path, bytes).map_err(|e| crate::private_fs::io_error(path, e))
}

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_REPORT_WRITE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Reserve space for the longest sidecar on filesystems with 255-byte components.
const MAX_REPORT_ID_BYTES: usize = 255 - ".counters.json".len();

fn valid_report_id(id: &str) -> bool {
    if id.is_empty()
        || id.len() > MAX_REPORT_ID_BYTES
        || id.trim() != id
        || id.starts_with('.')
        || id.ends_with('.')
        || id.contains("..")
        || id.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || id.chars().any(char::is_control)
    {
        return false;
    }
    // Pointers, caches and sidecars share this directory, including on case-insensitive volumes.
    let key = id.to_ascii_lowercase();
    !key.starts_with("latest")
        && !matches!(key.as_str(), "marks" | "cloud")
        && ![".counters", ".events", ".summary"].iter().any(|suffix| key.ends_with(suffix))
}

/// Derive every report and sidecar location from the same admitted identifier.
pub(crate) fn report_path(dir: &Path, id: &str) -> Result<PathBuf> {
    if !valid_report_id(id) {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(dir.join(format!("{id}.json")))
}

fn is_report_file(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(valid_report_id)
}

/// Snapshot ids of every saved report, oldest first. A missing directory is normal before the first scan. One that
/// can't be read doesn't show that there is no report.
pub(crate) fn report_ids(dir: &Path) -> Result<Vec<String>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(private_fs::io_error(dir, error)),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let path = entry.map_err(|error| private_fs::io_error(dir, error))?.path();
        if is_report_file(&path)
            && let Some(id) = path.file_stem().and_then(|stem| stem.to_str())
        {
            ids.push((locator_time(id), id.to_owned()));
        }
    }
    ids.sort_unstable();
    Ok(ids.into_iter().map(|(_, id)| id).collect())
}

/// Running totals of recent saved scans, oldest first. Use `SavedHistory` to inspect coverage.
pub fn counters_history(dir: &Path, now: &str, roster: &Roster) -> Vec<Counters> {
    SavedHistory::new(dir, roster).counters_history(now)
}

/// Admit a snapshot before rebasing it against the scans in `dir`.
pub fn rebase_on_scans_for_roster(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    roster: &Roster,
) -> Result<()> {
    let owner = culprit_core::ResolvedSnapshot::resolve(snapshot, roster)?.engine();
    rebase_on_scans_in(dir, snapshot, roster, owner)
}

#[cfg(test)]
thread_local! {
    pub(crate) static REPLAY_REBASES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn rebase_on_scans_in(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    roster: &Roster,
    engine: culprit_model::Engine,
) -> Result<()> {
    #[cfg(test)]
    REPLAY_REBASES.with(|count| count.set(count.get() + 1));
    SavedHistory::new(dir, roster).prepare(Preparation::Replay, snapshot, engine)?;
    Ok(())
}

pub(crate) fn id_epoch(id: &str) -> Option<f64> {
    Some(locator_time(id)?.timestamp() as f64)
}

/// When a scan was taken, as its ID says it.
pub(crate) fn id_instant(id: &str) -> Option<String> {
    Some(locator_time(id)?.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}

/// The newest scan, or the newest with a window. `None` when there is none, or when another version saved it. A file
/// that is there and can't be read is an error, because it doesn't show that nothing was scanned.
pub fn latest_summary(dir: &Path, window_minutes: Option<u32>) -> Result<Option<ReportSummary>> {
    let path = summary_path(dir, window_minutes);
    history::present(&path, history::summary(&path))
}

pub(crate) fn latest_selected_summary(
    dir: &Path,
    window_minutes: Option<u32>,
    population: Option<&culprit_model::identity::NativeIdentity>,
) -> Result<Option<ReportSummary>> {
    latest::selected(dir, window_minutes, population, None)
}

/// The comparison command explicitly selected the newest report. A bad selection is an error.
pub(crate) fn latest_plan_summary(directory: &Path) -> Result<Option<ReportSummary>> {
    let path = summary_path(directory, None);
    let bytes = match read_file(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::file(culprit_model::error::ErrorCode::InvalidInput, &path, &error)),
    };
    let summary: ReportSummary =
        serde_json::from_slice(&bytes).map_err(|error| malformed_report(&path, &bytes, &error))?;
    if summary.format != culprit_core::SNAPSHOT_FORMAT || !valid_report_id(&summary.id) {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Ok(Some(summary))
}

/// The most recent report, or the most recent one taken with a given window (in minutes).
pub fn latest(dir: &Path, window_minutes: Option<u32>) -> Result<Option<Report>> {
    let Some(summary) = latest_summary(dir, window_minutes)? else {
        return Ok(None);
    };
    load(&report_path(dir, &summary.id)?).map(Some)
}

pub fn load(path: &Path) -> Result<Report> {
    SavedFile::open(path)?.read(|bytes| {
        storage::decode(bytes).map_err(|e| {
            // `latest.json` is the one-line summary of the newest scan, not the scan itself.
            if serde_json::from_slice::<ReportSummary>(bytes).is_ok() {
                let file = path.display().to_string();
                return invalid_file(culprit_model::message!("engine.reports.summary", file = file))
                    .with_hint(culprit_model::message!("engine.reports.summary_hint"));
            }
            not_a_report(path, e)
        })
    })
}

#[derive(Deserialize)]
struct WrappedSnapshot {
    snapshot: culprit_core::SnapshotDraft,
}

#[derive(Deserialize)]
struct CounterBaselineSnapshot {
    format: u32,
    id: String,
    #[serde(default)]
    connection: String,
    #[serde(default)]
    environment: culprit_model::Environment,
    taken_at: String,
    #[serde(default)]
    identity: Option<culprit_model::identity::DatabaseIdentity>,
    server: culprit_model::ServerInfo,
    #[serde(default)]
    indexes: Vec<culprit_core::IndexStat>,
    #[serde(default)]
    observations: Vec<culprit_core::Observation>,
}

impl CounterBaselineSnapshot {
    fn into_snapshot(self) -> Option<culprit_core::SnapshotDraft> {
        if self.format != culprit_core::SNAPSHOT_FORMAT {
            return None;
        }
        Some(culprit_core::SnapshotDraft {
            runtime_populations: None,
            identity: self.identity,
            sources: Vec::new(),
            closed: Vec::new(),
            format: self.format,
            id: self.id,
            connection: self.connection,
            environment: self.environment,
            taken_at: self.taken_at,
            duration_ms: 0.0,
            server: self.server,
            workload: None,
            tables: Vec::new(),
            indexes: self.indexes,
            columns: Vec::new(),
            foreign_keys: Vec::new(),
            missing_indexes: Vec::new(),
            statistics: Vec::new(),
            waits: Vec::new(),
            resources: Vec::new(),
            settings: Vec::new(),
            pressure: None,
            notes: Vec::new(),
            options: None,
            query_families: Vec::new(),
            native: None,
            deadlocks: None,
            constraints: Vec::new(),
            histograms: None,
            evictions_before: None,
            sizes_before: None,
            observations: self.observations,
        })
    }
}

#[derive(Deserialize)]
struct WrappedCounterBaselineSnapshot {
    snapshot: CounterBaselineSnapshot,
}

/// Lightweight reader for `apply_operations`: deserializes only database identity, index contention/escalation
/// counters, and operational counters, skipping workloads, execution plans, catalog tables, findings, and `_culprit_store`.
fn decode_counter_baseline_snapshot(path: &Path, bytes: &[u8]) -> Result<culprit_core::SnapshotDraft> {
    let snapshot = read_history_json(
        path,
        bytes,
        |wrapped: WrappedCounterBaselineSnapshot| wrapped.snapshot,
        serde_json::from_slice,
    )?;
    let format = snapshot.format;
    snapshot.into_snapshot().ok_or_else(|| not_a_snapshot(path, snapshot_version_message(format)))
}

#[cfg(test)]
#[derive(Deserialize)]
struct StoredHistoryScan {
    snapshot: culprit_core::SnapshotDraft,
    #[serde(default, rename = "_culprit_store")]
    stored: Option<StoredRecordedChanges>,
}

#[cfg(test)]
#[derive(Deserialize)]
struct StoredRecordedChanges {
    recorded_changes: Vec<culprit_core::ChangeEvent>,
}

/// The prepared picture in a snapshot or report file, used to compare historical measurements.
/// Deserializes only `snapshot`, skipping findings and retained evidence differences directly in the JSON parser.
/// Analysis replay separately reads retained original input through `load_analysis_input`.
pub fn load_snapshot(path: &Path) -> Result<culprit_core::SnapshotDraft> {
    let mut snapshot = decode_snapshot(path)?;
    snapshot.render_recorded_messages();
    Ok(snapshot)
}

pub(crate) fn decode_snapshot(path: &Path) -> Result<culprit_core::SnapshotDraft> {
    decode_snapshot_in(path, None)
}

pub(crate) fn decode_snapshot_in(path: &Path, roster: Option<&Roster>) -> Result<culprit_core::SnapshotDraft> {
    read_saved_snapshot(path, roster, None)
}

pub(crate) fn decode_comparison_snapshot(
    path: &Path,
    roster: &Roster,
    source: &crate::PlanComparisonSource,
    expected_owner: Option<&EngineId>,
) -> Result<culprit_core::SnapshotDraft> {
    read_saved_snapshot(path, Some(roster), Some((source, expected_owner)))
}

fn read_saved_snapshot(
    path: &Path,
    roster: Option<&Roster>,
    comparison: Option<(&crate::PlanComparisonSource, Option<&EngineId>)>,
) -> Result<culprit_core::SnapshotDraft> {
    SavedFile::open(path)?.read(|bytes| decode_saved_snapshot(path, bytes, roster, comparison))
}

fn decode_saved_snapshot(
    path: &Path,
    bytes: &[u8],
    roster: Option<&Roster>,
    comparison: Option<(&crate::PlanComparisonSource, Option<&EngineId>)>,
) -> Result<culprit_core::SnapshotDraft> {
    if let Some(roster) = roster {
        storage::preflight_history_plans(path, bytes, roster, comparison)?;
        return culprit_model::with_roster_advice_fragments(roster, None, || decode_snapshot_bytes(path, bytes));
    }
    decode_snapshot_bytes(path, bytes)
}

pub(crate) fn load_snapshot_for_history(path: &Path, roster: &Roster) -> Result<culprit_core::SnapshotDraft> {
    let mut snapshot = decode_snapshot_in(path, Some(roster))?;
    admit_history(&snapshot, roster)?;
    snapshot.render_recorded_messages();
    Ok(snapshot)
}

pub(crate) fn admit_history(value: &(impl EngineOwners<EngineId> + ?Sized), roster: &Roster) -> Result<()> {
    roster.admit_value(value).map_err(Into::into)
}

fn decode_snapshot_bytes(path: &Path, bytes: &[u8]) -> Result<culprit_core::SnapshotDraft> {
    read_history_json(path, bytes, |wrapped: WrappedSnapshot| wrapped.snapshot, serde_json::from_slice)
}

#[derive(Deserialize)]
struct SnapshotHeader {
    format: Option<u32>,
}

#[derive(Deserialize)]
struct SnapshotFileHeader {
    format: Option<u32>,
    // Distinguish an absent snapshot key from a present JSON null.
    #[serde(default, deserialize_with = "present_snapshot")]
    snapshot: Option<Option<SnapshotHeader>>,
}

fn present_snapshot<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Option<SnapshotHeader>>, D::Error> {
    Option::<SnapshotHeader>::deserialize(deserializer).map(Some)
}

fn read_history_json<'de, W: Deserialize<'de>, T>(
    path: &Path,
    bytes: &'de [u8],
    unwrap: impl FnOnce(W) -> T,
    read_bare: impl FnOnce(&'de [u8]) -> serde_json::Result<T>,
) -> Result<T> {
    let mut error = match serde_json::from_slice(bytes) {
        Ok(wrapped) => return Ok(unwrap(wrapped)),
        Err(error) => error,
    };
    // Report scans take the streaming success path. Probe just the header on a data failure
    // to select bare snapshots by shape and recognize a known incompatible format.
    if error.is_data()
        && let Ok(header) = serde_json::from_slice::<SnapshotFileHeader>(bytes)
    {
        let format = match header.snapshot {
            Some(snapshot) => snapshot.and_then(|snapshot| snapshot.format),
            None => {
                match read_bare(bytes) {
                    Ok(snapshot) => return Ok(snapshot),
                    Err(bare_error) => error = bare_error,
                }
                header.format
            }
        };
        if let Some(reason) = format.and_then(snapshot_format_problem) {
            return Err(not_a_snapshot(path, reason));
        }
    }
    Err(not_a_snapshot(path, culprit_plans::json_parse_message(&error, Some(bytes))))
}

fn snapshot_version_message(format: u32) -> culprit_model::i18n::Message {
    culprit_model::message!("engine.reports.snapshot_format", found = format, expected = culprit_core::SNAPSHOT_FORMAT)
}

fn snapshot_format_problem(format: u32) -> Option<culprit_model::i18n::Message> {
    (format != culprit_core::SNAPSHOT_FORMAT).then(|| snapshot_version_message(format))
}

fn invalid_file(message: culprit_model::i18n::Message) -> Error {
    use culprit_model::error::{FailureClass, IoFailure};

    Error::invalid(message).with_class(FailureClass::Io { kind: IoFailure::Corrupt, code: None })
}

fn unreadable_summary(path: &Path) -> Error {
    invalid_file(culprit_model::message!("engine.reports.unreadable_summary", file = path.display().to_string()))
        .with_hint(culprit_model::message!("engine.reports.unreadable_summary_hint"))
}

fn not_a_report(path: &Path, why: culprit_model::i18n::Message) -> Error {
    invalid_file(culprit_model::message!("engine.reports.not_a_report", file = path.display().to_string(), why = why))
}

fn not_a_snapshot(path: &Path, why: culprit_model::i18n::Message) -> Error {
    invalid_file(culprit_model::message!("engine.reports.not_a_snapshot", file = path.display().to_string(), why = why))
}

pub(crate) fn malformed_report(path: &Path, bytes: &[u8], error: &serde_json::Error) -> Error {
    not_a_report(path, culprit_plans::json_parse_message(error, Some(bytes)))
}

/// Historical event backfills need only the prepared snapshot and any database-dated recorded changes,
/// skipping findings and the retained snapshot differences.
#[cfg(test)]
fn load_snapshot_and_recorded_changes(
    path: &Path,
) -> Result<(culprit_core::SnapshotDraft, Vec<culprit_core::ChangeEvent>)> {
    SavedFile::open(path)?.read(|bytes| decode_snapshot_and_recorded_changes(path, bytes))
}

#[cfg(test)]
fn decode_snapshot_and_recorded_changes(
    path: &Path,
    bytes: &[u8],
) -> Result<(culprit_core::SnapshotDraft, Vec<culprit_core::ChangeEvent>)> {
    read_history_json(
        path,
        bytes,
        |scan: StoredHistoryScan| {
            (scan.snapshot, scan.stored.map(|stored| stored.recorded_changes).unwrap_or_default())
        },
        |bytes| serde_json::from_slice(bytes).map(|snapshot| (snapshot, Vec::new())),
    )
}

#[cfg(test)]
thread_local! {
    pub(crate) static HISTORY_FULL_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Historical wording can use a prepared scan after its retained native receipts have been checked.
pub(crate) fn load_timeline_scan(
    path: &Path,
    roster: &Roster,
) -> Result<(culprit_core::SnapshotDraft, crate::analysis::Input, Vec<culprit_core::ChangeEvent>)> {
    let file = SavedFile::open(path)?;
    let scan = file.read(|bytes| decode_saved_snapshot(path, bytes, Some(roster), None))?;
    #[cfg(test)]
    HISTORY_FULL_DECODES.with(|count| count.set(count.get() + 1));
    let mut input = decode_analysis_input(path, file.document(path)?, Some(roster), storage::ReplayPurpose::Analyze)?;
    admit_history(&scan, roster)?;
    input.admit_history_inputs(roster)?;
    input.validate_retained_binding()?;
    let recorded = input.take_recorded_changes();
    Ok((scan, input, recorded))
}

/// Analysis reads retained input, while history's `load_snapshot` continues to read the scan's prepared picture. The
/// file is a saved report or a bare snapshot (`culprit analyze file.json`).
pub(crate) fn load_analysis_input(path: &Path) -> Result<crate::analysis::Input> {
    load_analysis_input_in(path, None)
}

pub(crate) fn load_analysis_input_in(path: &Path, roster: Option<&Roster>) -> Result<crate::analysis::Input> {
    read_analysis_input(path, roster, storage::ReplayPurpose::Analyze)
}

pub(crate) fn load_saved_input_in(
    path: &Path,
    row: Option<&crate::store::StoredConnection>,
    roster: Option<&Roster>,
) -> Result<crate::analysis::Input> {
    load_saved_input_for(path, row, roster, storage::ReplayPurpose::Analyze)
}

pub(crate) fn load_saved_selection_input(
    path: &Path,
    row: Option<&crate::store::StoredConnection>,
    roster: &Roster,
) -> Result<crate::analysis::Input> {
    load_saved_input_for(path, row, Some(roster), storage::ReplayPurpose::Select)
}

fn load_saved_input_for(
    path: &Path,
    row: Option<&crate::store::StoredConnection>,
    roster: Option<&Roster>,
    purpose: storage::ReplayPurpose,
) -> Result<crate::analysis::Input> {
    decode_saved_document(path, read_saved_document(path)?, row, roster, purpose)
}

/// Read and reject malformed or ambiguous JSON before any roster lookup. A paired reader can decode both
/// selected files before admitting either owner, without reopening a possibly changed file.
pub(crate) fn read_saved_document(path: &Path) -> Result<SavedDocument> {
    SavedFile::open(path)?.document(path)
}

pub(crate) fn decode_saved_document(
    path: &Path,
    document: SavedDocument,
    row: Option<&crate::store::StoredConnection>,
    roster: Option<&Roster>,
    purpose: storage::ReplayPurpose,
) -> Result<crate::analysis::Input> {
    check_report_owner(document.value.get(storage::OWNER_KEY), row, || EngineRefusal::InvalidSource.into())?;
    let input = decode_analysis_input(path, document, roster, purpose)?;
    require_saved_owner(&input.snapshot, row)?;
    Ok(input)
}

pub(crate) fn require_saved_owner(
    snapshot: &culprit_core::SnapshotDraft,
    row: Option<&crate::store::StoredConnection>,
) -> Result<()> {
    if row.is_some_and(|row| row.engine != snapshot.server.engine) {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

pub(crate) fn load_selection_input(path: &Path, roster: &Roster) -> Result<crate::analysis::Input> {
    read_analysis_input(path, Some(roster), storage::ReplayPurpose::Select)
}

fn read_analysis_input(
    path: &Path,
    roster: Option<&Roster>,
    purpose: storage::ReplayPurpose,
) -> Result<crate::analysis::Input> {
    decode_analysis_input(path, read_saved_document(path)?, roster, purpose)
}

pub(crate) use storage::{DeferredCollection, ReplayPurpose};

pub(crate) fn load_route_input(
    path: &Path,
    selected_id: &str,
    route: &crate::connection::SavedRoute,
    roster: &Roster,
    purpose: ReplayPurpose,
) -> Result<(crate::analysis::Input, Option<DeferredCollection>)> {
    let mut document = read_saved_document(path)?;
    let owner = document.value.as_object_mut().and_then(|object| object.remove(storage::OWNER_KEY));
    check_report_owner(owner.as_ref(), Some(&route.stored), || crate::reporting::report_route_denied(&route.name))?;
    let (input, collected) = decode_replay_input(path, document, Some(roster), purpose)?;
    if input.snapshot.id != selected_id || !input.snapshot.identity_names_this_database() {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    input.validate_retained_binding()?;
    Ok((input, collected))
}

/// A saved report that names its connection is read for no other one. A report that names none can lie in any folder.
fn check_report_owner(
    owner: Option<&serde_json::Value>,
    row: Option<&crate::store::StoredConnection>,
    denied: impl FnOnce() -> Error,
) -> Result<()> {
    let (Some(owner), Some(row)) = (owner, row) else { return Ok(()) };
    let owner =
        owner.as_str().filter(|value| culprit_model::valid_digest(value)).ok_or(EngineRefusal::InvalidSource)?;
    if owner != report_route(row)? {
        return Err(denied());
    }
    Ok(())
}

pub(crate) fn attach_selected_collection(
    path: &Path,
    report: &mut Report,
    collected: DeferredCollection,
    roster: &Roster,
) -> Result<()> {
    let evidence = report.evidence.as_mut().ok_or(EngineRefusal::InvalidSource)?;
    let original = collected.admit(&evidence.input, roster).map_err(|error| saved_report_error(path, error))?;
    evidence.collected = Some(original);
    storage::share_native_text(report);
    Ok(())
}

fn decode_analysis_input(
    path: &Path,
    document: SavedDocument,
    roster: Option<&Roster>,
    purpose: storage::ReplayPurpose,
) -> Result<crate::analysis::Input> {
    decode_replay_input(path, document, roster, purpose).map(|(input, _)| input)
}

fn decode_replay_input(
    path: &Path,
    document: SavedDocument,
    roster: Option<&Roster>,
    purpose: ReplayPurpose,
) -> Result<(crate::analysis::Input, Option<DeferredCollection>)> {
    use storage::SavedInputError;
    let value = &document.value;
    if value.get("snapshot").is_some() && value.get("findings").is_some() && value.get("summary").is_some() {
        return storage::replay_input(document, roster, purpose).map_err(|error| saved_report_error(path, error));
    }
    let SavedDocument { value, copy } = document;
    let snapshot = copy.read(|| storage::read_snapshot(value, roster)).map_err(|error| match error {
        SavedInputError::Decode(reason) => not_a_snapshot(path, reason),
        SavedInputError::Plan(error) => error,
    })?;
    Ok((crate::analysis::Input::from(snapshot), None))
}

fn saved_report_error(path: &Path, error: storage::SavedInputError) -> Error {
    match error {
        storage::SavedInputError::Decode(reason) => not_a_report(path, reason),
        storage::SavedInputError::Plan(error) => error,
    }
}

/// Check that a snapshot or report file can be read and decoded, without replay or engine policy.
pub fn validate_analysis_file(path: &Path) -> Result<()> {
    load_analysis_input(path).map(drop)
}

/// The saved scans of a connection, newest first, as their summaries tell them.
#[derive(Clone, Debug, Default)]
pub struct SavedReports {
    pub reports: Vec<ReportSummary>,
    /// Saved scans without a summary that can be read. They are there, and the list can't say what they found.
    pub unlisted: Vec<String>,
}

impl SavedReports {
    /// The newest scan of the whole workload. When its summary can't be read an older one never takes its place.
    pub(crate) fn newest(&self, dir: &Path) -> Result<Option<&ReportSummary>> {
        let listed = self.reports.iter().find(|summary| summary.workload_population.is_none());
        match self.unlisted.iter().rev().find(|id| !id.contains("-population-")) {
            Some(id) if listed.is_none_or(|summary| locator_time(id) > locator_time(&summary.id)) => {
                Err(unreadable_summary(&report_path(dir, id)?.with_extension("summary.json")))
            }
            _ => Ok(listed),
        }
    }
}

pub fn list(dir: &Path) -> Result<SavedReports> {
    let mut saved = SavedReports::default();
    for id in report_ids(dir)? {
        match history::summary(&report_path(dir, &id)?.with_extension("summary.json")) {
            Ok(summary) if summary.id == id => saved.reports.push(summary),
            // Another version saved it.
            Err(history::ReadFailure::Incompatible) => {}
            Ok(_) | Err(_) => saved.unlisted.push(id),
        }
    }
    saved.reports.sort_by_cached_key(|summary| std::cmp::Reverse(scan_time(&summary.taken_at, Some(&summary.id))));
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use culprit_model::window::MINUTES_PER_DAY;
    use culprit_portable_roster::engine_ids;

    #[cfg(unix)]
    #[test]
    fn shared_and_saved_report_reads_refuse_untrusted_files_before_decoding() {
        use super::*;
        let home = tempfile::tempdir().unwrap();
        let report = home.path().join("CANARY_REPORT_3a5e");
        let target = home.path().join("target");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &report).unwrap();
        assert!(SavedFile::open(&report).is_err());
        fs::remove_file(&report).unwrap();
        fs::File::create(&report).unwrap().set_len(MAX_REPORT_BYTES + 1).unwrap();
        let error = SavedFile::open(&report).err().unwrap();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert!(!serde_json::to_string(&error).unwrap().contains("CANARY_REPORT_3a5e"));
    }

    #[test]
    fn report_and_snapshot_readers_discard_wrong_typed_values_in_saved_plans() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        let mut report: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        report.as_object_mut().unwrap().remove("_culprit_store");
        report.as_object_mut().unwrap().remove("evidence");
        let query = report["snapshot"]["workload"]["queries"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|query| query["plan"]["root"]["id"].is_number())
            .unwrap();
        query["plan"]["root"]["id"] = serde_json::json!("reader-plan-marker");
        let wrapped = serde_json::to_vec_pretty(&report).unwrap();
        fs::write(&path, &wrapped).unwrap();
        let report_error = load(&path).unwrap_err();
        let replay_error = load_analysis_input(&path).err().unwrap();
        let snapshot_error = load_snapshot(&path).unwrap_err();
        let history_error = load_snapshot_and_recorded_changes(&path).unwrap_err();
        let category = culprit_model::message!("plans.parse.data");
        let report_failure = not_a_report(&path, category.clone());
        assert_eq!(report_error.message, report_failure.message);
        assert_eq!(replay_error.message, report_failure.message);

        // A wrapped scan retains the position where the outer JSON parser rejected its snapshot field.
        let position = serde_json::from_slice::<WrappedSnapshot>(&wrapped).err().unwrap();
        assert!(position.is_data() && position.line() > 0 && position.column() > 0);
        let wrapped_failure = not_a_snapshot(
            &path,
            culprit_model::message!(
                "plans.parse.position",
                category = category.clone(),
                line = position.line(),
                column = position.column()
            ),
        );
        assert_eq!(snapshot_error.message, wrapped_failure.message);
        assert_eq!(history_error.message, wrapped_failure.message);

        // A bare snapshot is decoded from a buffered value without outer stream coordinates.
        fs::write(&path, serde_json::to_vec_pretty(&report["snapshot"]).unwrap()).unwrap();
        let bare = load_snapshot(&path).unwrap_err();
        assert_eq!(bare.message, not_a_snapshot(&path, category).message);

        // A syntax error from the original stream still carries its real parser coordinates.
        fs::write(&path, b"{\n\"snapshot\":]reader-plan-marker}").unwrap();
        let syntax = load_snapshot(&path).unwrap_err();
        assert!(syntax.message.contains("invalid syntax at line 2, column "), "{syntax}");
        for error in [report_error, replay_error, snapshot_error, history_error, bare, syntax] {
            assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
            let published = culprit_model::error::mcp_operation_error(Err(&error));
            assert_eq!(published["class"], "io.corrupt");
            assert!(!published.to_string().contains(path.file_name().unwrap().to_str().unwrap()));
            assert!(!format!("{error:?}").contains("reader-plan-marker"), "{error:?}");
            assert!(!serde_json::to_string(&error).unwrap().contains("reader-plan-marker"), "{error:?}");
        }
    }

    #[test]
    fn saved_format_refusals_keep_their_own_catalog_messages() {
        use super::*;
        let path = std::env::temp_dir().join(format!("culprit-saved-format-{}.json", std::process::id()));
        let mut report: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        report.as_object_mut().unwrap().remove("evidence");
        report["_culprit_store"] = serde_json::json!({
            "version":0, "input":{"changes":[]}, "collected":null, "recorded_changes":[]
        });
        fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        let stored_error = format!("{} is not a Culprit report: Unsupported saved report encoding", path.display());
        assert_eq!(load(&path).unwrap_err().message, stored_error);
        assert_eq!(load_analysis_input(&path).err().unwrap().message, stored_error);

        report.as_object_mut().unwrap().remove("_culprit_store");
        report["snapshot"]["format"] = serde_json::json!(63);
        fs::write(&path, serde_json::to_vec(&report).unwrap()).unwrap();
        let reason = format!(
            "This snapshot uses format 63, and this version of Culprit reads format {}",
            culprit_core::SNAPSHOT_FORMAT
        );
        let report_error = format!("{} is not a Culprit report: {reason}", path.display());
        assert_eq!(load(&path).unwrap_err().message, report_error);
        assert_eq!(load_analysis_input(&path).err().unwrap().message, report_error);
        let snapshot_error = format!("{} is not a Culprit snapshot or report: {reason}", path.display());
        assert_eq!(load_snapshot(&path).unwrap_err().message, snapshot_error);
        assert_eq!(load_snapshot_and_recorded_changes(&path).unwrap_err().message, snapshot_error);
        let _ = fs::remove_file(path);
    }

    use culprit_model::snapshot_options::SnapshotOptions;

    use super::*;

    #[test]
    fn plan_sample_provenance_is_saved_as_a_fact_and_worded_when_read() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
        let engine = roster.require(&engine_ids::MYSQL).unwrap();
        use culprit_model::{i18n::scope, plan::facts::PlanSampleSource};
        let dir = std::env::temp_dir().join(format!("culprit-sample-language-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/mysql-demo.json")).unwrap();
        let query = snapshot.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.plan.is_some()).unwrap();
        let query_id = query.id.clone();
        query.plan.as_mut().unwrap().facts_mut().sample_source = Some(PlanSampleSource::Digest);
        scope("fr", || {
            save(&dir, &culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap())
                .unwrap()
        });
        let path = dir.join(format!("{}.json", snapshot.id));
        for language in ["en", "fr", "de", "es"] {
            scope(language, || {
                let restored = load_snapshot(&path).unwrap();
                let plan = restored.queries().iter().find(|q| q.id == query_id).unwrap().plan.as_ref().unwrap();
                assert_eq!(plan.facts.sample_source, Some(PlanSampleSource::Digest));
                assert_eq!(plan.props.get("Sample"), Some(&PlanSampleSource::Digest.sentence()));
            });
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn saved_source_labels_render_for_the_reader_and_keep_counter_identity() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
        let engine = roster.require(&engine_ids::YUGABYTE).unwrap();
        use culprit_model::i18n::scope;
        let dir = std::env::temp_dir().join(format!("culprit-source-language-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/yugabyte-demo.json")).unwrap();
        let workload = snapshot.workload.as_mut().unwrap();
        let source = workload.source.clone();
        let message = culprit_model::message!(
            "model.workload.source.ysql",
            scope = "node",
            node = "native-node",
            limited = "yes",
            role = "42"
        );
        workload.set_source_label(message.clone());
        let history_source = culprit_model::message!(
            "model.observation.source.ysql",
            relation = "yb_pg_stat_plans",
            scope = "node",
            node = "native-node",
            limited = "no",
            role = ""
        );
        let initial_history_note = culprit_model::message!("provider.yugabyte.plan_history.note");
        let partial_history_note = culprit_model::message!("provider.yugabyte.plan_history.partial");
        let history_note =
            culprit_model::i18n::Message::paragraph(vec![initial_history_note.clone(), partial_history_note.clone()]);
        let query_id = workload.queries[0].id.clone();
        workload.queries[0].plan_history = Some(culprit_core::PlanHistory {
            source: culprit_model::LocalizedText::new(history_source.clone()),
            note: culprit_model::LocalizedText::new(initial_history_note),
            kind: culprit_model::workload::PlanHistoryKind::Cache,
            captured_plan_id: None,
            captured_plan: None,
        });
        workload.queries[0].plan_history.as_mut().unwrap().append_note(partial_history_note);
        let activity_source = culprit_model::message!(
            "model.observation.source.ysql",
            relation = "yb_active_session_history",
            scope = "node",
            node = "native-node",
            limited = "yes",
            role = "42"
        );
        let weights = culprit_model::message!("provider.yugabyte.activity.weights");
        let visibility = culprit_model::message!("provider.yugabyte.terminations.role_visibility", role = "42");
        let resources_source = culprit_model::message!("provider.yugabyte.resources.source");
        let tracker_name = culprit_model::message!("provider.yugabyte.resources.root_tracker");
        let activity = culprit_yugabyte_knowledge::evidence::scan::activity_history_mut(&mut snapshot).unwrap();
        activity.period.source.set(activity_source.clone());
        activity.period.notes = vec![
            culprit_model::LocalizedText::engine("raw native context"),
            weights.clone().into(),
            culprit_model::LocalizedText::engine("raw trailing note"),
        ];
        culprit_yugabyte_knowledge::evidence::scan::termination_history_mut(&mut snapshot)
            .unwrap()
            .visibility
            .set(visibility.clone());
        let resources = culprit_yugabyte_knowledge::evidence::scan::node_resources_mut(&mut snapshot).unwrap();
        resources.source.set(resources_source.clone());
        resources.nodes[0].process_memory.as_mut().unwrap().name.set(tracker_name.clone());
        scope("fr", || {
            save(&dir, &culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap())
                .unwrap()
        });
        let stored: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join(format!("{}.json", snapshot.id))).unwrap()).unwrap();
        let stored_activity = stored["snapshot"]["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|obs| {
                obs["body"]["kind"] == "engine"
                    && obs["body"]["data"]["engine"] == "yugabyte"
                    && obs["body"]["data"]["fact"]["kind"] == "activity-history"
            })
            .map(|obs| &obs["body"]["data"]["fact"]["data"])
            .unwrap();
        assert_eq!(stored_activity["period"]["source"]["text"], "");
        let notes = &stored_activity["period"]["notes"];
        assert_eq!(notes[0]["text"], "raw native context");
        assert!(notes[0]["source"].is_null());
        assert_eq!(notes[1]["text"], "");
        assert_eq!(notes[2]["text"], "raw trailing note");
        for language in ["en", "fr", "de", "es"] {
            scope(language, || {
                let restored = load_snapshot(&dir.join(format!("{}.json", snapshot.id))).unwrap();
                let workload = restored.workload.as_ref().unwrap();
                assert_eq!(workload.source, source);
                assert_eq!(workload.source_name(), message.render());
                assert_eq!(
                    workload.source_label.as_ref().map(culprit_model::LocalizedText::text),
                    Some(message.render().as_str())
                );
                let history =
                    workload.queries.iter().find(|q| q.id == query_id).unwrap().plan_history.as_ref().unwrap();
                assert_eq!(history.source.text(), history_source.render());
                assert_eq!(history.note.text(), history_note.render());
                let activity = culprit_yugabyte_knowledge::evidence::scan::activity_history(&restored).unwrap();
                assert_eq!(activity.period.source.text(), activity_source.render());
                assert_eq!(
                    activity.period.notes.iter().map(culprit_model::LocalizedText::text).collect::<Vec<_>>(),
                    vec!["raw native context", weights.render().as_str(), "raw trailing note"]
                );
                assert_eq!(
                    culprit_yugabyte_knowledge::evidence::scan::termination_history(&restored)
                        .unwrap()
                        .visibility
                        .text(),
                    visibility.render()
                );
                let resources = culprit_yugabyte_knowledge::evidence::scan::node_resources(&restored).unwrap();
                assert_eq!(resources.source.text(), resources_source.render());
                assert_eq!(resources.nodes[0].process_memory.as_ref().unwrap().name.text(), tracker_name.render());
            });
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compact_summaries_render_nested_cost_and_period_arguments_for_the_reader() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&engine_ids::MSSQL).unwrap();
        use culprit_model::i18n::scope;
        let dir = std::env::temp_dir().join(format!("culprit-summary-language-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let french =
            scope("fr", || culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap());
        save(&dir, &french).unwrap();
        let stored: serde_json::Value = serde_json::from_slice(&fs::read(summary_path(&dir, None)).unwrap()).unwrap();
        assert_eq!(stored["headline"], "");
        assert!(stored["takeaway"].is_null());
        for language in ["en", "de", "fr", "es"] {
            scope(language, || {
                let expected =
                    culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap().summary;
                let summary = latest_summary(&dir, None).unwrap().unwrap();
                assert_eq!(summary.headline, expected.headline);
                assert_eq!(summary.takeaway, expected.takeaway);
                assert_eq!(summary.opportunities, expected.opportunities);
            });
        }
        // The count has its own card field; a count-only headline has no invented takeaway.
        let mut count_only = french.clone();
        count_only.summary.headline_message =
            Some(culprit_model::message!("summary.headline.opportunities", n = 1, count = "1"));
        count_only.summary.takeaway = None;
        count_only.summary.takeaway_message = None;
        let mut summary = summary_of(&count_only).for_storage();
        summary.render_messages();
        assert!(summary.takeaway.is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn saved_capability_reasons_and_actions_follow_the_reader_while_sql_stays_exact() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let engine = roster.require(&engine_ids::POSTGRES).unwrap();
        use culprit_model::i18n::scope;
        let dir = std::env::temp_dir().join(format!("culprit-capability-language-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        snapshot.workload = None;
        snapshot.server.capabilities.retain(|c| !c.is_workload_source());
        snapshot.server.missing.retain(|m| !m.capability.is_workload_source());
        let fragment = culprit_postgres_portable::advice_fragments::CREATE_STATEMENTS_EXTENSION;
        let sql = fragment.as_str();
        scope("fr", || {
            snapshot.server.missing.push(
                culprit_model::MissingCapability::new(
                    culprit_model::Capability::StatementStats,
                    culprit_model::message!("provider.postgres.capability.statements.not_installed"),
                )
                .with_fix(culprit_model::message!("provider.postgres.capability.statements.create", sql = sql))
                .with_action(
                    culprit_model::AdviceSql::from_fragment(fragment),
                    Some(culprit_model::message!("provider.postgres.capability.statements.preloaded")),
                ),
            );
            save(&dir, &culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap())
                .unwrap();
        });
        for language in ["en", "fr", "de"] {
            scope(language, || {
                let summary = latest_summary(&dir, None).unwrap().unwrap();
                assert_eq!(
                    summary.no_workload,
                    Some(culprit_model::t!("provider.postgres.capability.statements.not_installed"))
                );
                let restored = load_snapshot(&dir.join(format!("{}.json", snapshot.id))).unwrap();
                let missing = restored.missing_workload().unwrap();
                assert_eq!(missing.reason.text(), summary.no_workload.unwrap());
                assert_eq!(
                    missing.fix.as_ref().map(culprit_model::LocalizedText::text),
                    Some(culprit_model::t!("provider.postgres.capability.statements.create", sql = sql).as_str())
                );
                let action = missing.action.as_ref().unwrap();
                assert_eq!(action.sql, culprit_model::AdviceSql::from_fragment(fragment));
                assert_eq!(
                    action.detail.as_ref().map(culprit_model::LocalizedText::text),
                    Some(culprit_model::t!("provider.postgres.capability.statements.preloaded").as_str())
                );
            });
        }
        fs::remove_dir_all(dir).unwrap();
    }

    fn fixture_report(id: &str, window_minutes: u32) -> Report {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json");
        let mut report: Report = serde_json::from_str(&fs::read_to_string(path).expect("fixture")).expect("report");
        report.snapshot.id = id.into();
        if let Some(at) = id_epoch(id) {
            report.snapshot.taken_at = culprit_model::format::iso_from_epoch(at);
        }
        report.snapshot.options = Some(SnapshotOptions::default().with_window_minutes(window_minutes).unwrap());
        report
    }

    #[test]
    fn requested_populations_own_separate_latest_reports() {
        use culprit_model::identity::NativeIdentity;
        let dir = std::env::temp_dir().join(format!("culprit-population-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let default = fixture_report("20261101T100000.000Z", 60);
        save(&dir, &default).unwrap();
        let first = NativeIdentity::new("17");
        let second = NativeIdentity::new("18");
        for (id, population) in [("20261101T110000.000Z", &first), ("20261101T120000.000Z", &second)] {
            let mut report = fixture_report(id, 60);
            report.snapshot.options.as_mut().unwrap().workload_population = Some(population.clone());
            report.snapshot.workload.as_mut().unwrap().population = Some(population.clone());
            save(&dir, &report).unwrap();
            assert_eq!(latest_selected_summary(&dir, Some(60), Some(population)).unwrap().unwrap().id, id);
        }
        assert_eq!(latest_summary(&dir, None).unwrap().unwrap().id, default.snapshot.id);
        assert_eq!(latest_summary(&dir, Some(60)).unwrap().unwrap().id, default.snapshot.id);
        assert_eq!(latest_selected_summary(&dir, Some(60), Some(&first)).unwrap().unwrap().id, "20261101T110000.000Z");
        assert!(latest_selected_summary(&dir, Some(360), Some(&first)).unwrap().is_none());
        assert!(
            latest_selected_summary(&dir, Some(60), Some(&first.clone().qualified("context", "other")))
                .unwrap()
                .is_none()
        );
        assert!(latest_selected_summary(&dir, None, Some(&NativeIdentity::new(""))).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_a_newer_scan_of_the_same_owner_can_block_publication_for_a_population() {
        let root = tempfile::tempdir().unwrap();
        let population = culprit_model::identity::NativeIdentity::new("17");
        let first = culprit_model::plan::digest(b"old owner");
        let current = culprit_model::plan::digest(b"current owner");
        let publish = |id, owner: &str| {
            let mut report = fixture_report(id, 60);
            report.snapshot.options.as_mut().unwrap().workload_population = Some(population.clone());
            report.snapshot.workload.as_mut().unwrap().population = Some(population.clone());
            save_report(root.path(), &report, Some(owner.to_owned())).unwrap();
        };
        let latest = |window| latest::selected(root.path(), window, Some(&population), Some(&current)).unwrap();
        publish("20261101T120000.000Z", &first);
        for window in [None, Some(60)] {
            assert!(latest(window).is_none());
        }
        let current_id = "20261101T110000.000Z";
        publish(current_id, &current);
        publish("20261101T100000.000Z", &current);
        for window in [None, Some(60)] {
            assert_eq!(latest(window).unwrap().id, current_id);
        }
    }

    #[test]
    fn selected_latest_pointers_keep_millisecond_order_when_scans_finish_out_of_order() {
        use culprit_model::identity::NativeIdentity;
        let root = tempfile::tempdir().unwrap();
        let population = NativeIdentity::new("17").qualified("native-context", "exact");
        let suffix = population_key(&population).unwrap();
        let newer_id = format!("20261101T120000.900Z-population-{suffix}");
        let older_id = format!("20261101T120000.100Z-population-{suffix}");
        for id in [&newer_id, &older_id] {
            let mut report = fixture_report(id, 60);
            report.snapshot.options.as_mut().unwrap().workload_population = Some(population.clone());
            report.snapshot.workload.as_mut().unwrap().population = Some(population.clone());
            save(root.path(), &report).unwrap();
        }
        for window in [None, Some(60)] {
            assert_eq!(latest_selected_summary(root.path(), window, Some(&population)).unwrap().unwrap().id, newer_id);
        }
        assert!(latest_summary(root.path(), None).unwrap().is_none());
        assert_eq!(list(root.path()).unwrap().reports.len(), 2);
    }

    /// A connection scanned by another version keeps that version's files: its reports aren't read, so they are passed
    /// over as if absent (opening the connection scans; a digest has no scan before it), never an error.
    #[test]
    fn a_report_another_version_saved_is_passed_over() {
        let dir = std::env::temp_dir().join(format!("culprit-other-version-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let report = fixture_report("20261021T100000.000Z", 60);
        save(&dir, &report).unwrap();
        assert_eq!(latest_summary(&dir, None).unwrap().map(|s| s.format), Some(culprit_core::SNAPSHOT_FORMAT));
        let summaries = [
            dir.join("latest.json"),
            dir.join("latest-1h.json"),
            dir.join(format!("{}.summary.json", report.snapshot.id)),
        ];
        for path in &summaries {
            let mut older: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            older.as_object_mut().unwrap().remove("format");
            fs::write(path, serde_json::to_vec(&older).unwrap()).unwrap();
        }
        assert!(latest_summary(&dir, None).unwrap().is_none());
        assert!(latest_summary(&dir, Some(60)).unwrap().is_none());
        let saved = list(&dir).unwrap();
        assert!(saved.reports.is_empty() && saved.unlisted.is_empty());
        assert!(latest(&dir, None).unwrap().is_none());
        // The next scan this version saves is the latest again.
        save(&dir, &fixture_report("20261021T110000.000Z", 60)).unwrap();
        assert_eq!(latest_summary(&dir, Some(60)).unwrap().map(|s| s.id), Some("20261021T110000.000Z".to_string()));
        assert_eq!(list(&dir).unwrap().reports.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_summary_that_cannot_be_read_never_looks_like_a_connection_without_scans() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("reports");
        assert!(list(&dir).unwrap().reports.is_empty());
        assert!(latest_summary(&dir, None).unwrap().is_none());
        let ids = ["20261021T100000.000Z", "20261021T110000.000Z", "20261021T120000.000Z", "20261021T130000.000Z"];
        for id in ids {
            save(&dir, &fixture_report(id, 60)).unwrap();
        }
        fs::write(dir.join(format!("{}.summary.json", ids[1])), "{").unwrap();
        fs::remove_file(dir.join(format!("{}.summary.json", ids[2]))).unwrap();
        fs::copy(dir.join("latest.json"), dir.join(format!("{}.summary.json", ids[0]))).unwrap();
        let saved = list(&dir).unwrap();
        assert_eq!(saved.reports.iter().map(|summary| summary.id.as_str()).collect::<Vec<_>>(), [ids[3]]);
        assert_eq!(saved.unlisted, ids[..3], "one summary tells about another scan, one is damaged, one is gone");

        for (file, window) in [("latest.json", None), ("latest-1h.json", Some(60))] {
            let file = dir.join(file);
            fs::write(&file, "{").unwrap();
            for error in [
                latest_summary(&dir, window).unwrap_err(),
                latest(&dir, window).unwrap_err(),
                latest_selected_summary(&dir, window, None).unwrap_err(),
            ] {
                let said = format!("{} can't be read, so Culprit can't tell which scan is the latest.", file.display());
                assert_eq!(error.message, said);
                assert_eq!(error.hint.as_deref(), Some("Scan the connection again. The new scan is then the latest."));
            }
        }
        save(&dir, &fixture_report("20261021T140000.000Z", 60)).unwrap();
        for window in [None, Some(60)] {
            assert_eq!(latest_summary(&dir, window).unwrap().unwrap().id, "20261021T140000.000Z");
        }

        // An older scan never stands in for the newest one.
        assert_eq!(list(&dir).unwrap().newest(&dir).unwrap().unwrap().id, "20261021T140000.000Z");
        let summary = dir.join("20261021T140000.000Z.summary.json");
        fs::write(&summary, "{").unwrap();
        let error = list(&dir).unwrap().newest(&dir).map(|newest| newest.unwrap().id.clone()).unwrap_err();
        assert!(error.message.starts_with(&summary.display().to_string()), "{}", error.message);
        let only = SavedReports { reports: Vec::new(), unlisted: vec!["imported".into()] };
        assert!(only.newest(&dir).is_err());
        // A scan of one execution group isn't the whole workload.
        let group = format!("20261021T140000.000Z-population-{}", culprit_model::plan::digest(b"group"));
        let only = SavedReports { reports: Vec::new(), unlisted: vec![group] };
        assert!(only.newest(&dir).unwrap().is_none());

        // A folder that can't be read is an error too.
        let file = home.path().join("file");
        fs::write(&file, "").unwrap();
        assert!(report_ids(&file).is_err());
        assert!(list(&file).is_err());
    }

    #[test]
    fn history_rows_come_from_summary_sidecars_without_reading_reports() {
        let dir = std::env::temp_dir().join(format!("culprit-summary-header-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let report = fixture_report("20261021T100000.000Z", 60);
        save(&dir, &report).unwrap();
        assert_eq!(report_ids(&dir).unwrap(), vec![report.snapshot.id.clone()]);
        let path = dir.join(format!("{}.json", report.snapshot.id));
        let header = list(&dir).unwrap().reports;
        assert_eq!(header[0].window_minutes, Some(60));
        // The report itself isn't read for its row.
        let mut value = serde_json::to_value(display(&report)).unwrap();
        value["findings"] = serde_json::json!("Not a typed finding array");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(list(&dir).unwrap().reports[0].id, header[0].id);
        // Without its summary, a report has no row.
        fs::remove_file(dir.join(format!("{}.summary.json", report.snapshot.id))).unwrap();
        let saved = list(&dir).unwrap();
        assert!(saved.reports.is_empty());
        assert_eq!(saved.unlisted, std::slice::from_ref(&report.snapshot.id));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn report_and_sidecar_ids_cannot_select_another_path_or_a_workspace_pointer() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("saved");
        fs::create_dir(&dir).unwrap();
        let outside = home.path().join("outside");
        let mut report = fixture_report("custom.scan-1", 60);
        let mut pointer = summary_of(&report).for_storage();
        let oversized = "r".repeat(512);
        for id in [
            "",
            "../outside",
            r"..\outside",
            outside.to_str().unwrap(),
            "bad\0id",
            "bad\nid",
            "scan..nested",
            &oversized,
            "latest",
            "latest-1h",
            "marks",
            "cloud",
            "s.summary",
            "s.events",
            "s.counters",
        ] {
            report.snapshot.id = id.to_owned();
            pointer.id = id.to_owned();
            assert!(save(&dir, &report).is_err(), "accepted report id {id:?}");
            crate::history::keep_scan(&dir, &report.snapshot, None, &[]);
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "wrote inside the report directory for {id:?}");
            assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1, "wrote outside for {id:?}");

            let file = dir.join("latest.json");
            fs::write(&file, serde_json::to_vec(&pointer).unwrap()).unwrap();
            assert!(latest_summary(&dir, None).is_err());
            assert!(latest_plan_summary(&dir).is_err());
            fs::remove_file(file).unwrap();
        }
    }

    #[test]
    fn named_saved_readers_refuse_a_different_engine() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        fs::write(
            home.path().join("connections.toml"),
            "[connections.sample]\nengine = 'postgres'\nhost = 'fixture.invalid'\nenvironment = 'local'\n",
        )
        .unwrap();
        let service = workspace.reports();
        let report = fixture_report("20261021T100000.000Z", 60);
        save(&service.directory("sample").unwrap(), &report).unwrap();
        assert!(service.latest("sample", crate::ReportOptions::default()).is_err());
        assert!(service.at("sample", &report.snapshot.id).is_err());
        assert!(service.latest_snapshot("sample").is_err());
        let reached = std::cell::Cell::new(false);
        assert!(
            service
                .select_from_latest("sample", Default::default(), |_| {
                    reached.set(true);
                    Ok(())
                })
                .is_err()
        );
        assert!(!reached.get(), "invalid owners must fail before invoking the selector");
    }

    #[test]
    fn a_non_timestamp_report_id_is_listed_and_pointers_are_not() {
        let dir = std::env::temp_dir().join(format!("culprit-custom-report-id-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let report = fixture_report("custom_scan_canary_secret_database_8471", 60);
        save(&dir, &report).unwrap();
        fs::write(dir.join("marks.json"), b"{}").unwrap();
        fs::write(dir.join("cloud.json"), b"{}").unwrap();
        assert_eq!(report_ids(&dir).unwrap(), vec![report.snapshot.id.clone()]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_reports_keep_unavailable_replication_evidence_without_retained_replay_copies() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&engine_ids::MSSQL).unwrap();
        use culprit_core::telemetry::*;
        use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop};
        use culprit_protocol::ObservationReadContext;
        use std::time::SystemTime;
        let mut snapshot = fixture_report("20261021T100000.000Z", 60).snapshot;
        snapshot.pressure.get_or_insert_default().native.replication = Some(Box::new(ReplicationSnapshot {
            context: ObservationReadContext::collector(SystemTime::UNIX_EPOCH, SystemTime::UNIX_EPOCH).unwrap().into(),
            sources: vec![StateSourceCoverage::unavailable(
                "replication-channels".into(),
                culprit_model::error::ErrorCode::PermissionDenied,
                Some(CollectionStop::SourceUnavailable),
            )],
            observations: vec![],
        }));
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
        let explanation = report.sections.replication().expect("native source unavailability remains visible");
        assert!(explanation.entries.is_empty());
        assert_eq!(explanation.sources[0].state, culprit_model::coverage::SourceState::Unavailable);
        let client = serde_json::to_value(display(&report)).unwrap();
        assert_eq!(
            *crate::reports::displayed_detail(&client, "shared", "replication").unwrap(),
            serde_json::to_value(explanation).unwrap()
        );
        assert!(client.get("evidence").is_none());
    }

    #[test]
    fn saved_lock_baselines_use_only_earlier_matching_scans_and_write_nothing() {
        use crate::capture_fixtures::mssql_test_ext::*;
        let dir = std::env::temp_dir().join(format!("culprit-lock-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let make = |id: &str, at: &str| {
            let mut r = fixture_report(id, 60);
            r.snapshot.taken_at = at.into();
            r.snapshot.server.started_at = Some("2026-10-01T00:00:00Z".into());
            r.snapshot.indexes[0].native = Some(
                culprit_mssql::catalog::index_operations::contention::IndexContention {
                    source_owner: Some(culprit_model::identity::SharedResourceIdentity {
                        engine: engine_ids::MSSQL,
                        kind: culprit_model::identity::SharedResourceKind::Node,
                        namespace: culprit_model::identity::NativeIdentity::new("controlled-native-cluster"),
                        native: culprit_model::identity::NativeIdentity::new("controlled-native-member"),
                    }),
                    reset: culprit_model::time::ResetMarker::Generation("controlled-native-index-generation".into()),
                    row_lock_waits: 1.0,
                    row_lock_wait_ms: 13_000.0,
                    ..Default::default()
                }
                .into_native(),
            );
            r
        };
        let old = make("20261018T100000Z", "2026-10-18T10:00:00Z");
        save(&dir, &old).unwrap();
        let future = make("20261018T130000Z", "2026-10-18T13:00:00Z");
        save(&dir, &future).unwrap();
        let mut wrong = make("20261018T110000Z", "2026-10-18T11:00:00Z");
        wrong.snapshot.server.database = "another_database".into();
        save(&dir, &wrong).unwrap();
        let contents = || -> Vec<_> {
            let mut files: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
            files.sort();
            files
                .into_iter()
                .map(|p| {
                    let b = fs::read(&p).unwrap();
                    (p, b)
                })
                .collect()
        };
        let original = contents();
        let mut current = make("20261018T120000Z", "2026-10-18T12:00:00Z").snapshot;
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let owner = roster.require(&engine_ids::MSSQL).unwrap();
        rebase_on_scans_in(&dir, &mut current, &roster, owner).unwrap();
        assert_eq!(current.mssql().unwrap().contention_before.as_ref().unwrap().taken_at, old.snapshot.taken_at);
        assert_eq!(
            current
                .mssql()
                .unwrap()
                .contention_before
                .as_ref()
                .unwrap()
                .since(&current.index_counters(), &current.indexes[0].base)
                .unwrap()
                .waits,
            0.0
        );
        assert_eq!(contents(), original);
        // A matching probe uptime cannot let the nearest point's unknown counter generation borrow an older one.
        let mut unknown = make("20261018T113000Z", "2026-10-18T11:30:00Z");
        unknown.snapshot.indexes[0].contention_mut().unwrap().reset = culprit_model::time::ResetMarker::Unknown;
        save(&dir, &unknown).unwrap();
        rebase_on_scans_in(&dir, &mut current, &roster, owner).unwrap();
        assert!(current.mssql().unwrap().contention_before.is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_hours_scan_keeps_its_own_latest_pointer() {
        let dir = std::env::temp_dir().join(format!("culprit-reports-window-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        save(&dir, &fixture_report("20261013T080000Z", MINUTES_PER_DAY)).expect("save the day scan");
        save(&dir, &fixture_report("20261013T090000Z", 360)).expect("save the 6h scan");

        assert!(dir.join("latest-6h.json").exists());
        // The 6-hour scan doesn't take the 24-hour window's place.
        let id = |window: Option<u32>| latest(&dir, window).expect("read").expect("a report").snapshot.id;
        assert_eq!(id(Some(MINUTES_PER_DAY)), "20261013T080000Z");
        assert_eq!(id(Some(360)), "20261013T090000Z");
        assert_eq!(id(None), "20261013T090000Z");
        // An earlier scan that finishes later cannot replace the newer global or per-window pointer.
        save(&dir, &fixture_report("20261013T083000Z", 360)).unwrap();
        assert_eq!(id(None), "20261013T090000Z");
        assert_eq!(id(Some(360)), "20261013T090000Z");
        let summary = latest_summary(&dir, Some(360)).unwrap().expect("6h summary");
        assert_eq!(summary.window_minutes, Some(360));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn opaque_report_ids_do_not_supply_timestamps_or_fractional_precision() {
        let at = "2026-10-21T10:00:00Z";
        for id in [
            "20261021T100000",
            "20261021T100000-archive",
            "20261021T100000.900Z-archive",
            "20261021T100000.900Z-population-custom",
        ] {
            assert!(valid_report_id(id));
            assert!(locator_time(id).is_none());
            assert_eq!(scan_time(at, Some(id)), scan_time(at, None));
        }
    }

    #[test]
    fn latest_pointers_compare_scan_times_instead_of_id_spellings() {
        let dir = std::env::temp_dir().join(format!("culprit-reports-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let assert_latest = |expected: &str| {
            for window in [None, Some(60)] {
                assert_eq!(latest_summary(&dir, window).unwrap().unwrap().id, expected);
                assert_eq!(latest(&dir, window).unwrap().unwrap().snapshot.id, expected);
            }
        };
        // A UTC ID without fractional digits sorts after every fractional ID in the same second.
        save(&dir, &fixture_report("20261021T100000Z", 60)).unwrap();
        save(&dir, &fixture_report("20261021T100000.500Z", 60)).unwrap();
        save(&dir, &fixture_report("20261021T100000.250Z", 60)).unwrap();
        assert_latest("20261021T100000.500Z");
        assert_eq!(report_ids(&dir).unwrap(), ["20261021T100000Z", "20261021T100000.250Z", "20261021T100000.500Z"]);
        assert_eq!(list(&dir).unwrap().reports[0].id, "20261021T100000.500Z");

        let mut newer = fixture_report("release-10", 60);
        newer.snapshot.taken_at = "2026-10-21T12:00:01+02:00".into();
        save(&dir, &newer).unwrap();
        let mut older = fixture_report("release-9", 60);
        older.snapshot.taken_at = "2026-10-21T10:00:00Z".into();
        save(&dir, &older).unwrap();
        assert_latest("release-10");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn historical_snapshot_loads_skip_findings_and_retained_diffs() {
        let dir = std::env::temp_dir().join(format!("culprit-snapshot-stream-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut report = fixture_report("20261018T100000Z", 60);
        let event = culprit_core::ChangeEvent::new(
            culprit_model::events::EventKind::Setting,
            culprit_model::events::EventSource::Database,
            "work_mem",
            "2026-10-18T09:30:00Z",
            "Setting work_mem changed",
        );
        report
            .evidence
            .get_or_insert_with(|| culprit_core::ReportEvidence {
                input: Box::new(report.snapshot.clone()),
                collected: None,
                recorded_changes: Vec::new(),
            })
            .recorded_changes = vec![event.clone()];
        save(&dir, &report).unwrap();
        let path = dir.join(format!("{}.json", report.snapshot.id));
        let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // Corrupt findings and retained input diff: full `load` fails, but `load_snapshot` and
        // `load_snapshot_and_recorded_changes` skip them in the JSON parser.
        value["findings"] = serde_json::json!("not-a-finding-array");
        value["_culprit_store"]["input"] = serde_json::json!("not-a-diff");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(load(&path).is_err());
        let loaded = load_snapshot(&path).unwrap();
        assert_eq!(loaded.id, report.snapshot.id);
        let (loaded, recorded) = load_snapshot_and_recorded_changes(&path).unwrap();
        assert_eq!(loaded.id, report.snapshot.id);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].id, event.id);

        let bare_path = dir.join("bare-snapshot.json");
        fs::write(&bare_path, serde_json::to_vec(&report.snapshot).unwrap()).unwrap();
        assert_eq!(load_snapshot(&bare_path).unwrap().id, report.snapshot.id);
        let (bare, bare_recorded) = load_snapshot_and_recorded_changes(&bare_path).unwrap();
        assert_eq!(bare.id, report.snapshot.id);
        assert!(bare_recorded.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn counter_baseline_scan_skips_heavy_workload_fields_and_stops_streaming_once_settled() {
        let dir = std::env::temp_dir().join(format!("culprit-counter-stream-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut prev = fixture_report("20261018T090000.000Z", 60);
        prev.snapshot.taken_at = "2026-10-18T09:00:00Z".into();
        prev.snapshot.bind_identity(culprit_model::identity::DatabaseIdentity::server(
            prev.snapshot.server.engine.clone(),
            &prev.snapshot.server.database.clone(),
            "stream.invalid",
            5432,
            None,
        ));
        prev.snapshot.set_counters(vec![culprit_model::resources::OperationalCounter {
            kind: culprit_model::resources::OperationalCounterKind::StandbyConflicts,
            subject: "standby".into(),
            scope: culprit_model::resources::FileScope::Database,
            count: 10.0,
            since: Some("2026-10-01T00:00:00Z".into()),
            last_event_at: None,
            before: None,
        }]);
        save(&dir, &prev).unwrap();

        // Corrupt workload and tables in the saved candidate: `load_snapshot` fails, while `apply_operations`
        // skips them via `CounterBaselineSnapshot`.
        let prev_path = dir.join("20261018T090000.000Z.json");
        let mut prev_json: serde_json::Value = serde_json::from_slice(&fs::read(&prev_path).unwrap()).unwrap();
        prev_json["snapshot"]["workload"] = serde_json::json!("unparsed-heavy-workload");
        prev_json["snapshot"]["tables"] = serde_json::json!("unparsed-tables");
        fs::write(&prev_path, serde_json::to_vec(&prev_json).unwrap()).unwrap();
        assert!(load_snapshot(&prev_path).is_err());

        // Write a malformed older file that would fail if opened; once the first candidate settles (no index contention),
        // streaming returns immediately without touching older files.
        let older_unreached = dir.join("20261018T080000.000Z.json");
        fs::write(&older_unreached, b"{not valid json").unwrap();

        let mut current = prev.snapshot.clone();
        current.id = "20261018T100000.000Z".into();
        current.taken_at = "2026-10-18T10:00:00Z".into();
        current.counters_mut().next().unwrap().count = 25.0;
        let owner = crate::fixture_admission::fixture_engine(&current.server.engine);
        culprit_core::analysis::history::apply_operations(
            &SavedHistory::new(&dir, crate::fixture_admission::fixture_roster()),
            &mut current,
            None,
            owner,
        );
        assert_eq!(current.counters_mut().next().unwrap().before.as_ref().map(|b| b.count), Some(10.0));

        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <ReportSummary as ts_rs::TS>::export(&config).unwrap();
    }
}
