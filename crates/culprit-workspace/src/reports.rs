//! Reports on disk, one JSON file per scan: `<data>/reports/<connection>/<snapshot id>.json`, plus
//! `<snapshot id>.counters.json` with the running totals that trends for cumulative sources are built from.

#[cfg(test)]
use culprit_core::engine_ids;
use std::fs;
use std::path::{Path, PathBuf};

use culprit_core::{
    EngineId, EngineOwners, EngineRefusal, Error, MINUTES_PER_DAY, Report, Result, Roster, window_label,
};

use crate::private_fs;
use crate::trends::{self, Counters};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod compilation;
mod storage;
pub(crate) use compilation::apply as apply_compilation_baseline;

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
    let mut matching =
        sections.iter().filter(|section| section["header"]["id"] == id || section["detail"]["kind"] == id);
    let section = matching.next()?;
    assert!(matching.next().is_none(), "duplicate {id} section");
    assert_eq!(section["kind"], family);
    assert_eq!(section["header"]["id"], id);
    assert_eq!(section["detail"]["kind"], id);
    Some(section["detail"].get("body").expect("tagged section body"))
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
    pub workload_population: Option<culprit_core::telemetry::NativeIdentity>,
    /// The server as the scan saw it ("MariaDB 11.8.9"), so a list of connections can tell MariaDB from MySQL.
    pub product: Option<String>,
    /// Why the scan has no query history ("Query Store is OFF on this database."); `None` when it has one.
    pub no_workload: Option<String>,
    #[serde(default)]
    pub takeaway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub headline_message: Option<culprit_core::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub takeaway_message: Option<culprit_core::i18n::Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub no_workload_message: Option<culprit_core::i18n::Message>,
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
    population: Option<&culprit_core::telemetry::NativeIdentity>,
) -> Result<PathBuf> {
    let Some(population) = population else { return Ok(summary_path(dir, window_minutes)) };
    let key = population_key(population)?;
    let window = window_minutes.map(window_label).unwrap_or_else(|| "any".into());
    Ok(dir.join(format!("latest-{window}-population-{key}.json")))
}

/// The complete source-owned identity determines filenames; native IDs are never interpolated into paths.
pub(crate) fn population_key(population: &culprit_core::telemetry::NativeIdentity) -> Result<String> {
    if !population.is_valid() {
        return Err(culprit_core::telemetry::CollectionStop::InvalidPage.error());
    }
    let encoded = serde_json::to_vec(population).map_err(|error| Error::internal(error.to_string()))?;
    Ok(culprit_core::telemetry::digest(&encoded))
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
    Ok(culprit_core::telemetry::digest(&bytes))
}

/// Trusted embeddings can publish an already-collected report to a named saved source.
pub fn save_for_connection(workspace: &crate::Workspace, name: &str, report: &Report) -> Result<()> {
    let connections = workspace.connection_service();
    let route = connections.saved_route(name)?;
    let routes = connections.durable_routes();
    let _current = routes.lock_current(&route)?;
    save_owned(&workspace.paths().reports_dir(&route.stored.id), report, &route.stored)
}

pub(crate) fn save_owned(dir: &Path, report: &Report, row: &crate::store::StoredConnection) -> Result<()> {
    if report.snapshot.server.engine != row.engine {
        return Err(culprit_core::EngineRefusal::InvalidSource.into());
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
    if let Some(counters) = Counters::of(report) {
        let json = serde_json::to_vec(&counters).map_err(|e| Error::internal(e.to_string()))?;
        write_atomic(&path.with_extension("counters.json"), &json)?;
    }
    let json = serde_json::to_vec_pretty(&summary.for_storage()).map_err(|e| Error::internal(e.to_string()))?;
    write_atomic(&path.with_extension("summary.json"), &json)?;
    if latest_selected_summary(dir, None, population)?.is_none_or(|old| may_replace_latest(&old, &summary)) {
        write_atomic(&any_path, &json)?;
    }
    if let Some((minutes, path)) = summary.window_minutes.zip(window_path)
        && latest_selected_summary(dir, Some(minutes), population)?.is_none_or(|old| may_replace_latest(&old, &summary))
    {
        write_atomic(&path, &json)?;
    }
    crate::RequestOperation::report_indexed();
    Ok(())
}

fn may_replace_latest(old: &ReportSummary, new: &ReportSummary) -> bool {
    fn time(summary: &ReportSummary) -> Option<chrono::DateTime<chrono::Utc>> {
        let at = chrono::DateTime::parse_from_rfc3339(&summary.taken_at).ok()?.to_utc();
        // Workspace timestamps have second precision, but their IDs distinguish scans within that second.
        let timestamp = summary.id.split_inclusive('Z').next().unwrap_or_default();
        let precise = chrono::NaiveDateTime::parse_from_str(timestamp, "%Y%m%dT%H%M%S%.fZ")
            .ok()
            .map(|t| t.and_utc())
            .filter(|id| at.timestamp_subsec_nanos() == 0 && id.timestamp() == at.timestamp());
        Some(precise.unwrap_or(at))
    }
    // A timestamp that doesn't parse can't establish an ordering: the last writer wins.
    time(old).zip(time(new)).is_none_or(|(old, new)| old <= new)
}

// A report can contain a full acquired snapshot, plans and its derived findings. Apply the
// same envelope to explicit reads, saved replay, and writes so a saved report can be re-opened.
const MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;

fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    private_fs::read_regular_bounded(path, MAX_REPORT_BYTES)
}

pub(crate) fn read_report_bytes(path: &Path) -> Result<Vec<u8>> {
    read_file(path).map_err(|error| {
        let code = match error.kind() {
            std::io::ErrorKind::NotFound => culprit_core::ErrorCode::NotFound,
            _ => culprit_core::ErrorCode::InvalidInput,
        };
        Error::file(code, path, &error)
    })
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

/// Snapshot ids of every saved report, oldest first.
pub(crate) fn report_ids(dir: &Path) -> Vec<String> {
    try_report_ids(dir).unwrap_or_default()
}

/// A missing directory is normal before the first scan. A failed enumeration
/// cannot establish that a requested timeline is empty.
pub(crate) fn try_report_ids(dir: &Path) -> Result<Vec<String>> {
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
            ids.push(id.to_owned());
        }
    }
    ids.sort();
    Ok(ids)
}

/// Running totals of every saved scan in the last [`trends::HISTORY_DAYS`] days, oldest first, from their counters files.
pub fn counters_history(dir: &Path, now: &str, roster: &Roster) -> Vec<Counters> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let oldest = trends::epoch(now).map(|t| t - trends::HISTORY_DAYS * 86_400.0).unwrap_or(f64::MIN);
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    paths.sort();
    let mut out = Vec::new();
    for path in paths.iter().filter(|p| is_report_file(p)) {
        let id = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        // Snapshot ids are their UTC timestamps (`20261011T120000.000Z`); skip old ones without opening them.
        if id_epoch(&id).is_some_and(|t| t < oldest) {
            continue;
        }
        if let Some(c) = read_counters(dir, &id, roster) {
            out.push(c);
        }
    }
    out.retain(|c| trends::epoch(&c.taken_at).is_some_and(|t| t >= oldest));
    out.sort_by(|a, b| a.taken_at.cmp(&b.taken_at));
    out
}

/// Admit a snapshot before rebasing it against the scans in `dir`.
pub fn rebase_on_scans_for_roster(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    roster: &Roster,
) -> Result<()> {
    let owner = culprit_core::ResolvedSnapshot::resolve(snapshot, roster)?.engine();
    rebase_on_scans_in(dir, snapshot, roster, owner);
    Ok(())
}

pub(crate) fn rebase_on_scans_in(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    roster: &Roster,
    engine: culprit_core::ResolvedEngine,
) {
    rebase_on_scans_with(dir, snapshot, roster, |before, current| {
        culprit_core::operations::compare_in(before, current, engine);
    });
}

#[cfg(test)]
thread_local! {
    pub(crate) static REPLAY_REBASES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn rebase_on_scans_with(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    roster: &Roster,
    compare: impl FnOnce(&culprit_core::SnapshotDraft, &mut culprit_core::SnapshotDraft),
) {
    #[cfg(test)]
    REPLAY_REBASES.with(|count| count.set(count.get() + 1));
    compilation::apply(dir, snapshot, None, roster);
    if let Some(baseline) = evictions_baseline(dir, snapshot, roster) {
        snapshot.evictions_before = Some(baseline);
    }
    apply_counter_baselines_with(dir, snapshot, None, roster, compare);
    rebuild_timeline(dir, snapshot, roster);
}

/// Compare lock escalations, index lock contention and operational counters against saved scans in `dir`.
/// For any selected workload window (1h, 6h, 24h, 7d, 30d or custom), walks backward through compatible scans of the
/// same native counter generations inside that window so a scan taken a minute or a few hours ago does not hide
/// escalations or waits that happened earlier in the window. Writes nothing.
#[cfg(test)]
fn apply_counter_baselines(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    immediate: Option<&culprit_core::SnapshotDraft>,
) {
    apply_counter_baselines_with(
        dir,
        snapshot,
        immediate,
        crate::fixture_admission::fixture_roster(),
        culprit_core::operations::compare,
    );
}

pub(crate) fn apply_counter_baselines_in(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    immediate: Option<&culprit_core::SnapshotDraft>,
    engine: culprit_core::ResolvedEngine,
    roster: &Roster,
) {
    apply_counter_baselines_with(dir, snapshot, immediate, roster, |before, current| {
        culprit_core::operations::compare_in(before, current, engine);
    });
}

fn apply_counter_baselines_with(
    dir: &Path,
    snapshot: &mut culprit_core::SnapshotDraft,
    immediate: Option<&culprit_core::SnapshotDraft>,
    roster: &Roster,
    compare: impl FnOnce(&culprit_core::SnapshotDraft, &mut culprit_core::SnapshotDraft),
) {
    if !culprit_core::operations::has_baseline_inputs(snapshot) {
        return;
    }
    let now = trends::epoch(&snapshot.taken_at);
    let window_secs = f64::from(snapshot.options.as_ref().map_or(MINUTES_PER_DAY, |o| o.window_in_minutes())) * 60.0;
    let min_cover_secs = window_secs * 0.8;
    let max_age_secs = window_secs * 1.25;
    let lookback_secs = (trends::HISTORY_DAYS * 86_400.0).max(max_age_secs);

    let immediate_candidate = immediate
        .filter(|p| {
            p.id != snapshot.id
                && crate::history::same_database(p, snapshot)
                && trends::epoch(&p.taken_at).zip(now).is_some_and(|(at, now)| at <= now)
        })
        .cloned();
    let immediate_id = immediate_candidate.as_ref().map(|c| c.id.clone());

    let disk_ids = report_ids(dir)
        .into_iter()
        .rev()
        .filter(|id| {
            *id != snapshot.id && id_epoch(id).zip(now).is_some_and(|(at, now)| at < now && at >= now - lookback_secs)
        })
        .take(200)
        .collect::<Vec<_>>();

    let current_ref = &*snapshot;
    let disk_candidates = disk_ids.into_iter().filter_map(move |id| {
        if immediate_id.as_deref() == Some(id.as_str()) {
            return None;
        }
        let previous = load_counter_baseline_snapshot(&report_path(dir, &id).ok()?).ok()?;
        admit_history(&previous, roster).ok()?;
        if !crate::history::same_database(&previous, current_ref)
            || trends::epoch(&previous.taken_at).zip(now).is_none_or(|(at, now)| at >= now)
        {
            return None;
        }
        Some(previous)
    });

    let mut first_candidate: Option<culprit_core::SnapshotDraft> = None;
    let mut chosen: Option<culprit_core::SnapshotDraft> = None;
    let mut zero_escalation_cover: Option<culprit_core::SnapshotDraft> = None;
    let mut zero_contention_cover: Option<culprit_core::SnapshotDraft> = None;

    for candidate in immediate_candidate.into_iter().chain(disk_candidates) {
        if first_candidate.is_none() {
            first_candidate = Some(candidate.clone());
        }
        let has_baseline = culprit_core::EscalationBaseline::from_scan(&candidate, current_ref).is_some()
            || culprit_core::ContentionBaseline::from_scan(&candidate, current_ref).is_some();
        if chosen.is_none() {
            // Missing native owner/reset proof in the closest matching scan cannot be bypassed by an older one.
            if !has_baseline {
                if let Some(first) = &first_candidate {
                    compare(first, snapshot);
                }
                snapshot.escalations_before = None;
                snapshot.contention_before = None;
                return;
            }
            chosen = Some(candidate);
            continue;
        }
        if !has_baseline {
            break;
        }
        let age_secs = trends::epoch(&candidate.taken_at).zip(now).map(|(at, now)| now - at);
        if age_secs.is_some_and(|age| age <= max_age_secs) {
            chosen = Some(candidate);
            continue;
        }
        // When the oldest scan inside the window covers only a fraction of it (for example, a scan 1 minute ago before
        // selecting 1h or 6h), an older scan with the same native owner/generations and unchanged per-index counters
        // can extend that proof. Table sums alone cannot establish it.
        let chosen_age =
            chosen.as_ref().and_then(|c| trends::epoch(&c.taken_at).zip(now)).map(|(at, now)| now - at).unwrap_or(0.0);
        if chosen_age < min_cover_secs {
            if culprit_core::EscalationBaseline::from_scan(&candidate, current_ref).is_some_and(|baseline| {
                current_ref
                    .indexes
                    .iter()
                    .filter(|index| index.contention.is_some())
                    .all(|index| baseline.since(current_ref, &index.schema, &index.table) == Some(0.0))
            }) {
                zero_escalation_cover = Some(candidate.clone());
            }
            if culprit_core::ContentionBaseline::from_scan(&candidate, current_ref).is_some_and(|b| {
                current_ref
                    .indexes
                    .iter()
                    .filter(|i| i.contention.is_some())
                    .all(|i| b.since(i).is_some_and(|d| d.waits == 0.0 && d.wait_ms == 0.0))
            }) {
                zero_contention_cover = Some(candidate);
            }
        }
        break;
    }

    // Operational counters keep their own source/reset contract. Missing index-counter authority must not erase
    // their independent comparison with the closest saved scan.
    if let Some(first) = &first_candidate {
        compare(first, snapshot);
    }

    if let Some(previous) = chosen.as_ref() {
        snapshot.escalations_before =
            culprit_core::EscalationBaseline::from_scan(zero_escalation_cover.as_ref().unwrap_or(previous), snapshot);
        snapshot.contention_before =
            culprit_core::ContentionBaseline::from_scan(zero_contention_cover.as_ref().unwrap_or(previous), snapshot);
    }
}

/// A saved scan's timeline from Culprit's scans built again from the counters the scans before it saved beside it in
/// `dir`, with this version's reading of each step (`trends::from_scans`): a step a saved scan misread (a statement
/// that outran the whole database, everything since a reset in one bucket) reads as the counters say, and a step they
/// can't account for in full stays marked so. The saved timeline stays where no earlier counters are kept, and only
/// counters files already saved are read: nothing is written.
pub fn rebuild_timeline(dir: &Path, snapshot: &mut culprit_core::SnapshotDraft, roster: &Roster) {
    trends::WorkloadPreparation::Replay.apply(snapshot, |taken_at| {
        let Some(now) = trends::epoch(taken_at) else { return vec![] };
        let oldest = now - trends::HISTORY_DAYS * 86_400.0;
        report_ids(dir)
            .into_iter()
            .filter(|id| id_epoch(id).is_some_and(|at| at >= oldest - 1.0 && at < now))
            .filter_map(|id| read_counters(dir, &id, roster))
            .collect()
    });
}

/// [`trends::evictions_baseline`] over the scans saved in `dir` (the last [`trends::HISTORY_DAYS`] days, a day or more
/// before `snapshot`), oldest first, stopping at the first the count continues: the oldest. Writes nothing.
pub fn evictions_baseline(
    dir: &Path,
    snapshot: &culprit_core::SnapshotDraft,
    roster: &Roster,
) -> Option<culprit_core::CountBaseline> {
    trends::evictions(snapshot)?;
    let at = trends::epoch(&snapshot.taken_at)?;
    let newest = at - culprit_core::PER_DAY_MIN_HOURS * 3600.0;
    let oldest = at - trends::HISTORY_DAYS * 86_400.0;
    let mut history = Vec::new();
    for id in report_ids(dir) {
        // Ids are UTC timestamps to the millisecond, so a scan within a second of the cut is read and judged by its own.
        if id_epoch(&id).is_none_or(|t| t < oldest - 1.0 || t > newest + 1.0) {
            continue;
        }
        // A report without a counters file has none to give.
        let Some(counters) = read_counters(dir, &id, roster) else { continue };
        history.push(counters);
        if let Some(baseline) = trends::evictions_baseline(&history, snapshot) {
            return Some(baseline);
        }
    }
    None
}

fn read_counters(dir: &Path, id: &str, roster: &Roster) -> Option<Counters> {
    let bytes = read_file(&report_path(dir, id).ok()?.with_extension("counters.json")).ok()?;
    let counters = serde_json::from_slice::<Counters>(&bytes).ok()?;
    admit_history(&counters, roster).ok()?;
    Some(counters)
}

pub(crate) fn id_epoch(id: &str) -> Option<f64> {
    let t = chrono::NaiveDateTime::parse_from_str(id.get(..15)?, "%Y%m%dT%H%M%S").ok()?;
    Some(t.and_utc().timestamp() as f64)
}

pub fn latest_summary(dir: &Path, window_minutes: Option<u32>) -> Option<ReportSummary> {
    read_summary(&summary_path(dir, window_minutes))
}

pub(crate) fn latest_selected_summary(
    dir: &Path,
    window_minutes: Option<u32>,
    population: Option<&culprit_core::telemetry::NativeIdentity>,
) -> Result<Option<ReportSummary>> {
    Ok(read_summary(&selected_summary_path(dir, window_minutes, population)?)
        .filter(|summary| summary.workload_population.as_ref() == population))
}

/// The comparison command explicitly selected the newest report. A bad selection is an error.
pub(crate) fn latest_plan_summary(directory: &Path) -> Result<Option<ReportSummary>> {
    let path = summary_path(directory, None);
    let bytes = match read_file(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::file(culprit_core::ErrorCode::InvalidInput, &path, &error)),
    };
    let summary: ReportSummary =
        serde_json::from_slice(&bytes).map_err(|error| malformed_report(&path, &bytes, &error))?;
    if summary.format != culprit_core::SNAPSHOT_FORMAT || !valid_report_id(&summary.id) {
        return Err(culprit_core::EngineRefusal::InvalidSource.into());
    }
    Ok(Some(summary))
}

/// A summary this version wrote, of a report it reads; `None` for one another version left behind.
fn read_summary(path: &Path) -> Option<ReportSummary> {
    let bytes = read_file(path).ok()?;
    let mut summary: ReportSummary = serde_json::from_slice(&bytes).ok()?;
    if summary.format != culprit_core::SNAPSHOT_FORMAT || !valid_report_id(&summary.id) {
        return None;
    }
    summary.render_messages();
    Some(summary)
}

/// The most recent report, or the most recent one taken with a given window (in minutes).
pub fn latest(dir: &Path, window_minutes: Option<u32>) -> Result<Option<Report>> {
    let Some(summary) = latest_summary(dir, window_minutes) else {
        return Ok(None);
    };
    load(&report_path(dir, &summary.id)?).map(Some)
}

pub fn load(path: &Path) -> Result<Report> {
    let bytes = read_report_bytes(path)?;
    storage::decode(&bytes).map_err(|e| {
        // `latest.json` is the one-line summary of the newest scan, not the scan itself.
        if serde_json::from_slice::<ReportSummary>(&bytes).is_ok() {
            return invalid_file(culprit_core::message!("engine.reports.summary", file = path.display().to_string()))
                .with_hint(culprit_core::message!("engine.reports.summary_hint"));
        }
        not_a_report(path, e)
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
    environment: culprit_core::Environment,
    taken_at: String,
    #[serde(default)]
    identity: Option<culprit_core::DatabaseIdentity>,
    server: culprit_core::ServerInfo,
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
            suspect_pages: None,
            runtime_populations: None,
            identity: self.identity,
            sources: Vec::new(),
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
            plan_cache: None,
            tuning: None,
            deadlocks: None,
            constraints: Vec::new(),
            histograms: None,
            escalations_before: None,
            compilations_before: None,
            contention_before: None,
            evictions_before: None,
            sizes_before: None,
            redaction_stamps: None,
            observations: self.observations,
        })
    }
}

#[derive(Deserialize)]
struct WrappedCounterBaselineSnapshot {
    snapshot: CounterBaselineSnapshot,
}

/// Lightweight reader for `apply_counter_baselines`: deserializes only database identity, index contention/escalation
/// counters, and operational counters, skipping workloads, execution plans, catalog tables, findings, and `_culprit_store`.
fn load_counter_baseline_snapshot(path: &Path) -> Result<culprit_core::SnapshotDraft> {
    let bytes = read_report_bytes(path)?;
    let snapshot = read_history_json(
        path,
        &bytes,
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
    let bytes = read_report_bytes(path)?;
    if let Some(roster) = roster {
        storage::preflight_history_plans(path, &bytes, roster, comparison)?;
        return culprit_model::with_roster_advice_fragments(roster, None, || decode_snapshot_bytes(path, &bytes));
    }
    decode_snapshot_bytes(path, &bytes)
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

fn snapshot_version_message(format: u32) -> culprit_core::i18n::Message {
    culprit_core::message!("engine.reports.snapshot_format", found = format, expected = culprit_core::SNAPSHOT_FORMAT)
}

fn snapshot_format_problem(format: u32) -> Option<culprit_core::i18n::Message> {
    (format != culprit_core::SNAPSHOT_FORMAT).then(|| snapshot_version_message(format))
}

fn invalid_file(message: culprit_core::i18n::Message) -> Error {
    use culprit_core::error::{FailureClass, IoFailure};

    Error::invalid(message).with_class(FailureClass::Io { kind: IoFailure::Corrupt, code: None })
}

fn not_a_report(path: &Path, why: culprit_core::i18n::Message) -> Error {
    invalid_file(culprit_core::message!("engine.reports.not_a_report", file = path.display().to_string(), why = why))
}

fn not_a_snapshot(path: &Path, why: culprit_core::i18n::Message) -> Error {
    invalid_file(culprit_core::message!("engine.reports.not_a_snapshot", file = path.display().to_string(), why = why))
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
    let bytes = read_report_bytes(path)?;
    decode_snapshot_and_recorded_changes(path, &bytes)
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
    let bytes = read_report_bytes(path)?;
    storage::preflight_history_plans(path, &bytes, roster, None)?;
    let scan = culprit_model::with_roster_advice_fragments(roster, None, || decode_snapshot_bytes(path, &bytes))?;
    #[cfg(test)]
    HISTORY_FULL_DECODES.with(|count| count.set(count.get() + 1));
    let mut input =
        decode_analysis_input(path, analysis_json(path, &bytes)?, Some(roster), storage::ReplayPurpose::Analyze)?;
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
) -> Result<(crate::analysis::Input, bool)> {
    load_saved_input_for(path, row, roster, storage::ReplayPurpose::Analyze)
}

pub(crate) fn load_saved_selection_input(
    path: &Path,
    row: Option<&crate::store::StoredConnection>,
    roster: &Roster,
) -> Result<(crate::analysis::Input, bool)> {
    load_saved_input_for(path, row, Some(roster), storage::ReplayPurpose::Select)
}

fn load_saved_input_for(
    path: &Path,
    row: Option<&crate::store::StoredConnection>,
    roster: Option<&Roster>,
    purpose: storage::ReplayPurpose,
) -> Result<(crate::analysis::Input, bool)> {
    decode_saved_document(path, read_saved_document(path)?, row, roster, purpose)
}

/// Read and reject malformed or ambiguous JSON before any roster lookup. A paired reader can decode both
/// selected files before admitting either owner, without reopening a possibly changed file.
pub(crate) fn read_saved_document(path: &Path) -> Result<serde_json::Value> {
    let bytes = read_report_bytes(path)?;
    analysis_json(path, &bytes)
}

pub(crate) fn decode_saved_document(
    path: &Path,
    value: serde_json::Value,
    row: Option<&crate::store::StoredConnection>,
    roster: Option<&Roster>,
    purpose: storage::ReplayPurpose,
) -> Result<(crate::analysis::Input, bool)> {
    let owned = check_report_owner(value.get(storage::OWNER_KEY), row, || EngineRefusal::InvalidSource.into())?;
    let input = decode_analysis_input(path, value, roster, purpose)?;
    require_saved_owner(&input.snapshot, row)?;
    Ok((input, owned))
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
    let bytes = read_report_bytes(path)?;
    decode_analysis_input(path, analysis_json(path, &bytes)?, roster, purpose)
}

pub(crate) use storage::{DeferredCollection, ReplayPurpose};

pub(crate) fn load_route_input(
    path: &Path,
    selected_id: &str,
    route: &crate::connection::SavedRoute,
    roster: &Roster,
    purpose: ReplayPurpose,
) -> Result<(crate::analysis::Input, Option<DeferredCollection>, bool)> {
    let bytes = read_report_bytes(path)?;
    let mut value = analysis_json(path, &bytes)?;
    let owner = value.as_object_mut().and_then(|object| object.remove(storage::OWNER_KEY));
    let owned =
        check_report_owner(owner.as_ref(), Some(&route.stored), || crate::reporting::report_route_denied(&route.name))?;
    let (input, collected) = decode_replay_input(path, value, Some(roster), purpose)?;
    if input.snapshot.id != selected_id || !input.snapshot.identity_names_this_database() {
        return Err(culprit_core::EngineRefusal::InvalidSource.into());
    }
    input.validate_retained_binding()?;
    Ok((input, collected, owned))
}

/// Explicit provenance binds every saved reader before replay. A path-based report can be
/// associated with a directory without acquiring that route's token authority.
fn check_report_owner(
    owner: Option<&serde_json::Value>,
    row: Option<&crate::store::StoredConnection>,
    denied: impl FnOnce() -> Error,
) -> Result<bool> {
    let (Some(owner), Some(row)) = (owner, row) else { return Ok(false) };
    let owner = owner
        .as_str()
        .filter(|value| culprit_core::telemetry::valid_digest(value))
        .ok_or(EngineRefusal::InvalidSource)?;
    if owner != report_route(row)? {
        return Err(denied());
    }
    Ok(true)
}

pub(crate) fn attach_selected_collection(
    path: &Path,
    report: &mut Report,
    collected: DeferredCollection,
    roster: &Roster,
) -> Result<()> {
    let evidence = report.evidence.as_mut().ok_or(EngineRefusal::InvalidSource)?;
    let mut original = collected.admit(&evidence.input, roster).map_err(|error| saved_report_error(path, error))?;
    // Only the prepared analysis copy gets route stamps. Deferred evidence follows the same
    // rule as an eagerly admitted original even when the file claimed it was already shared.
    crate::redaction_ingress::detach_snapshot(&mut original);
    evidence.collected = Some(original);
    storage::share_native_text(report);
    Ok(())
}

fn analysis_json(path: &Path, bytes: &[u8]) -> Result<serde_json::Value> {
    crate::json::read_unique(bytes).map_err(|error| malformed_report(path, bytes, &error))
}

fn decode_analysis_input(
    path: &Path,
    value: serde_json::Value,
    roster: Option<&Roster>,
    purpose: storage::ReplayPurpose,
) -> Result<crate::analysis::Input> {
    decode_replay_input(path, value, roster, purpose).map(|(input, _)| input)
}

fn decode_replay_input(
    path: &Path,
    value: serde_json::Value,
    roster: Option<&Roster>,
    purpose: ReplayPurpose,
) -> Result<(crate::analysis::Input, Option<DeferredCollection>)> {
    use storage::SavedInputError;
    if value.get("snapshot").is_some() && value.get("findings").is_some() && value.get("summary").is_some() {
        return storage::replay_input(value, roster, purpose).map_err(|error| saved_report_error(path, error));
    }
    let snapshot = storage::read_snapshot(value, roster).map_err(|error| match error {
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

pub fn list(dir: &Path) -> Result<Vec<ReportSummary>> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut out: Vec<ReportSummary> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| is_report_file(p))
        .filter_map(|p| {
            let id = p.file_stem()?.to_str()?;
            read_summary(&p.with_extension("summary.json")).filter(|s| s.id == id)
        })
        .collect();
    out.sort_by(|a, b| b.taken_at.cmp(&a.taken_at));
    Ok(out)
}

#[cfg(test)]
mod tests {

    #[cfg(unix)]
    #[test]
    fn shared_and_saved_report_reads_refuse_untrusted_files_before_decoding() {
        use super::*;
        let home = tempfile::tempdir().unwrap();
        let report = home.path().join("CANARY_REPORT_3a5e");
        let target = home.path().join("target");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &report).unwrap();
        assert!(read_report_bytes(&report).is_err());
        fs::remove_file(&report).unwrap();
        fs::File::create(&report).unwrap().set_len(MAX_REPORT_BYTES + 1).unwrap();
        let error = read_report_bytes(&report).unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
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
        let category = culprit_core::message!("plans.parse.data");
        let report_failure = not_a_report(&path, category.clone());
        assert_eq!(report_error.message, report_failure.message);
        assert_eq!(replay_error.message, report_failure.message);

        // A wrapped scan retains the position where the outer JSON parser rejected its snapshot field.
        let position = serde_json::from_slice::<WrappedSnapshot>(&wrapped).err().unwrap();
        assert!(position.is_data() && position.line() > 0 && position.column() > 0);
        let wrapped_failure = not_a_snapshot(
            &path,
            culprit_core::message!(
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
            assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
            let published = culprit_core::error::mcp_operation_error(Err(&error));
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

    use culprit_core::SnapshotOptions;

    use super::*;

    #[test]
    fn plan_sample_provenance_is_saved_as_a_fact_and_worded_when_read() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
        let engine = roster.require(&engine_ids::MYSQL).unwrap();
        use culprit_core::{PlanSampleSource, i18n::scope};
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
        use culprit_core::i18n::scope;
        let dir = std::env::temp_dir().join(format!("culprit-source-language-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/yugabyte-demo.json")).unwrap();
        let workload = snapshot.workload.as_mut().unwrap();
        let source = workload.source.clone();
        let message = culprit_core::message!(
            "model.workload.source.ysql",
            scope = "node",
            node = "native-node",
            limited = "yes",
            role = "42"
        );
        workload.set_source_label(message.clone());
        let history_source = culprit_core::message!(
            "model.observation.source.ysql",
            relation = "yb_pg_stat_plans",
            scope = "node",
            node = "native-node",
            limited = "no",
            role = ""
        );
        let initial_history_note = culprit_core::message!("provider.yugabyte.plan_history.note");
        let partial_history_note = culprit_core::message!("provider.yugabyte.plan_history.partial");
        let history_note =
            culprit_core::i18n::Message::paragraph(vec![initial_history_note.clone(), partial_history_note.clone()]);
        let query_id = workload.queries[0].id.clone();
        workload.queries[0].plan_history = Some(culprit_core::PlanHistory {
            source: culprit_core::LocalizedText::new(history_source.clone()),
            note: culprit_core::LocalizedText::new(initial_history_note),
            kind: culprit_core::PlanHistoryKind::Cache,
            captured_plan_id: None,
            captured_plan: None,
        });
        workload.queries[0].plan_history.as_mut().unwrap().append_note(partial_history_note);
        let activity_source = culprit_core::message!(
            "model.observation.source.ysql",
            relation = "yb_active_session_history",
            scope = "node",
            node = "native-node",
            limited = "yes",
            role = "42"
        );
        let weights = culprit_core::message!("provider.yugabyte.activity.weights");
        let visibility = culprit_core::message!("provider.yugabyte.terminations.role_visibility", role = "42");
        let resources_source = culprit_core::message!("provider.yugabyte.resources.source");
        let tracker_name = culprit_core::message!("provider.yugabyte.resources.root_tracker");
        let activity = culprit_core::facts::yugabyte::activity_history_mut(&mut snapshot).unwrap();
        activity.period.source.set(activity_source.clone());
        activity.period.notes = vec!["raw native context".into(), weights.clone().into(), "raw trailing note".into()];
        culprit_core::facts::yugabyte::termination_history_mut(&mut snapshot)
            .unwrap()
            .visibility
            .set(visibility.clone());
        let resources = culprit_core::facts::yugabyte::node_resources_mut(&mut snapshot).unwrap();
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
                    workload.source_label.as_ref().map(culprit_core::LocalizedText::text),
                    Some(message.render().as_str())
                );
                let history =
                    workload.queries.iter().find(|q| q.id == query_id).unwrap().plan_history.as_ref().unwrap();
                assert_eq!(history.source.text(), history_source.render());
                assert_eq!(history.note.text(), history_note.render());
                let activity = culprit_core::facts::yugabyte::activity_history(&restored).unwrap();
                assert_eq!(activity.period.source.text(), activity_source.render());
                assert_eq!(
                    activity.period.notes.iter().map(culprit_core::LocalizedText::text).collect::<Vec<_>>(),
                    vec!["raw native context", weights.render().as_str(), "raw trailing note"]
                );
                assert_eq!(
                    culprit_core::facts::yugabyte::termination_history(&restored).unwrap().visibility.text(),
                    visibility.render()
                );
                let resources = culprit_core::facts::yugabyte::node_resources(&restored).unwrap();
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
        use culprit_core::i18n::scope;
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
                let summary = latest_summary(&dir, None).unwrap();
                assert_eq!(summary.headline, expected.headline);
                assert_eq!(summary.takeaway, expected.takeaway);
                assert_eq!(summary.opportunities, expected.opportunities);
            });
        }
        // The count has its own card field; a count-only headline has no invented takeaway.
        let mut count_only = french.clone();
        count_only.summary.headline_message =
            Some(culprit_core::message!("summary.headline.opportunities", n = 1, count = "1"));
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
        use culprit_core::i18n::scope;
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
                culprit_core::MissingCapability::new(
                    culprit_core::Capability::StatementStats,
                    culprit_core::message!("provider.postgres.capability.statements.not_installed"),
                )
                .with_fix(culprit_core::message!("provider.postgres.capability.statements.create", sql = sql))
                .with_action(
                    culprit_model::AdviceSql::from_fragment(fragment),
                    Some(culprit_core::message!("provider.postgres.capability.statements.preloaded")),
                ),
            );
            save(&dir, &culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, engine).unwrap())
                .unwrap();
        });
        for language in ["en", "fr", "de"] {
            scope(language, || {
                let summary = latest_summary(&dir, None).unwrap();
                assert_eq!(
                    summary.no_workload,
                    Some(culprit_core::t!("provider.postgres.capability.statements.not_installed"))
                );
                let restored = load_snapshot(&dir.join(format!("{}.json", snapshot.id))).unwrap();
                let missing = restored.missing_workload().unwrap();
                assert_eq!(missing.reason.text(), summary.no_workload.unwrap());
                assert_eq!(
                    missing.fix.as_ref().map(culprit_core::LocalizedText::text),
                    Some(culprit_core::t!("provider.postgres.capability.statements.create", sql = sql).as_str())
                );
                let action = missing.action.as_ref().unwrap();
                assert_eq!(action.sql, culprit_model::AdviceSql::from_fragment(fragment));
                assert_eq!(
                    action.detail.as_ref().map(culprit_core::LocalizedText::text),
                    Some(culprit_core::t!("provider.postgres.capability.statements.preloaded").as_str())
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
            report.snapshot.taken_at = culprit_core::format::iso_from_epoch(at);
        }
        report.snapshot.options = Some(SnapshotOptions::default().with_window_minutes(window_minutes).unwrap());
        report
    }

    #[test]
    fn requested_populations_own_separate_latest_reports() {
        use culprit_core::telemetry::NativeIdentity;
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
        assert_eq!(latest_summary(&dir, None).unwrap().id, default.snapshot.id);
        assert_eq!(latest_summary(&dir, Some(60)).unwrap().id, default.snapshot.id);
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
    fn selected_latest_pointers_keep_millisecond_order_when_scans_finish_out_of_order() {
        use culprit_core::telemetry::NativeIdentity;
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
        assert!(latest_summary(root.path(), None).is_none());
        assert_eq!(list(root.path()).unwrap().len(), 2);
    }

    /// A connection scanned by another version keeps that version's files: its reports aren't read, so they are passed
    /// over as if absent (opening the connection scans; a digest has no scan before it), never an error.
    #[test]
    fn a_report_another_version_saved_is_passed_over() {
        let dir = std::env::temp_dir().join(format!("culprit-other-version-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let report = fixture_report("20261021T100000.000Z", 60);
        save(&dir, &report).unwrap();
        assert_eq!(latest_summary(&dir, None).map(|s| s.format), Some(culprit_core::SNAPSHOT_FORMAT));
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
        assert!(latest_summary(&dir, None).is_none());
        assert!(latest_summary(&dir, Some(60)).is_none());
        assert!(list(&dir).unwrap().is_empty());
        assert!(latest(&dir, None).unwrap().is_none());
        // The next scan this version saves is the latest again.
        save(&dir, &fixture_report("20261021T110000.000Z", 60)).unwrap();
        assert_eq!(latest_summary(&dir, Some(60)).map(|s| s.id), Some("20261021T110000.000Z".to_string()));
        assert_eq!(list(&dir).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_rows_come_from_summary_sidecars_without_reading_reports() {
        let dir = std::env::temp_dir().join(format!("culprit-summary-header-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let report = fixture_report("20261021T100000.000Z", 60);
        save(&dir, &report).unwrap();
        assert_eq!(report_ids(&dir), vec![report.snapshot.id.clone()]);
        let path = dir.join(format!("{}.json", report.snapshot.id));
        let header = list(&dir).unwrap();
        assert_eq!(header[0].window_minutes, Some(60));
        // The report itself isn't read for its row.
        let mut value = serde_json::to_value(display(&report)).unwrap();
        value["findings"] = serde_json::json!("Not a typed finding array");
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(list(&dir).unwrap()[0].id, header[0].id);
        // Without its summary, a report has no row.
        fs::remove_file(dir.join(format!("{}.summary.json", report.snapshot.id))).unwrap();
        assert!(list(&dir).unwrap().is_empty());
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
            assert!(latest_summary(&dir, None).is_none());
            assert!(latest_plan_summary(&dir).is_err());
            fs::remove_file(file).unwrap();
        }
    }

    #[test]
    fn named_saved_readers_refuse_a_different_engine_even_without_redaction_stamps() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        fs::write(
            home.path().join("connections.toml"),
            "[connections.sample]\nengine = 'postgres'\nhost = 'fixture.invalid'\nenvironment = 'local'\n",
        )
        .unwrap();
        let service = workspace.report_service();
        let report = fixture_report("20261021T100000.000Z", 60);
        save(&service.try_reports_dir("sample").unwrap(), &report).unwrap();
        assert!(service.latest_report_with_secrets("sample", None, None).is_err());
        assert!(service.report_at_with_secrets("sample", &report.snapshot.id, None).is_err());
        assert!(service.latest_snapshot("sample").is_err());
        let reached = std::cell::Cell::new(false);
        assert!(
            service
                .select_from_latest("sample", None, |_| {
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
        assert_eq!(report_ids(&dir), vec![report.snapshot.id.clone()]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn client_reports_keep_unavailable_replication_evidence_without_retained_replay_copies() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let engine = roster.require(&engine_ids::MSSQL).unwrap();
        use culprit_core::telemetry::*;
        use std::time::SystemTime;
        let mut snapshot = fixture_report("20261021T100000.000Z", 60).snapshot;
        snapshot.pressure.get_or_insert_default().native.replication = Some(Box::new(ReplicationSnapshot {
            context: ObservationReadContext::collector(SystemTime::UNIX_EPOCH, SystemTime::UNIX_EPOCH).unwrap().into(),
            sources: vec![StateSourceCoverage::unavailable(
                "replication-channels".into(),
                culprit_core::ErrorCode::PermissionDenied,
                Some(CollectionStop::SourceUnavailable),
            )],
            observations: vec![],
        }));
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, engine).unwrap();
        let explanation = report.sections.replication().expect("native source unavailability remains visible");
        assert!(explanation.entries.is_empty());
        assert_eq!(explanation.sources[0].state, culprit_core::SourceState::Unavailable);
        let client = serde_json::to_value(display(&report)).unwrap();
        assert_eq!(
            *crate::reports::displayed_detail(&client, "shared", "replication").unwrap(),
            serde_json::to_value(explanation).unwrap()
        );
        assert!(client.get("evidence").is_none());
    }

    #[test]
    fn saved_lock_baselines_use_only_earlier_matching_scans_and_write_nothing() {
        let dir = std::env::temp_dir().join(format!("culprit-lock-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let make = |id: &str, at: &str| {
            let mut r = fixture_report(id, 60);
            r.snapshot.taken_at = at.into();
            r.snapshot.server.started_at = Some("2026-10-01T00:00:00Z".into());
            r.snapshot.indexes[0].contention = Some(culprit_core::IndexContention {
                source_owner: Some(culprit_core::telemetry::SharedResourceIdentity {
                    engine: engine_ids::MSSQL,
                    kind: culprit_core::telemetry::SharedResourceKind::Node,
                    namespace: culprit_core::telemetry::NativeIdentity::new("controlled-native-cluster"),
                    native: culprit_core::telemetry::NativeIdentity::new("controlled-native-member"),
                }),
                reset: culprit_core::ResetMarker::Generation("controlled-native-index-generation".into()),
                row_lock_waits: 1.0,
                row_lock_wait_ms: 13_000.0,
                ..Default::default()
            });
            r
        };
        let old = make("20261018T100000", "2026-10-18T10:00:00Z");
        save(&dir, &old).unwrap();
        let future = make("20261018T130000", "2026-10-18T13:00:00Z");
        save(&dir, &future).unwrap();
        let mut wrong = make("20261018T110000", "2026-10-18T11:00:00Z");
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
        let mut current = make("20261018T120000", "2026-10-18T12:00:00Z").snapshot;
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
        let owner = roster.require(&engine_ids::MSSQL).unwrap();
        rebase_on_scans_in(&dir, &mut current, &roster, owner);
        assert_eq!(current.contention_before.as_ref().unwrap().taken_at, old.snapshot.taken_at);
        assert_eq!(current.contention_before.as_ref().unwrap().since(&current.indexes[0]).unwrap().waits, 0.0);
        assert_eq!(contents(), original);
        // A matching probe uptime cannot let the nearest point's unknown counter generation borrow an older one.
        let mut unknown = make("20261018T113000", "2026-10-18T11:30:00Z");
        unknown.snapshot.indexes[0].contention.as_mut().unwrap().reset = culprit_core::ResetMarker::Unknown;
        save(&dir, &unknown).unwrap();
        rebase_on_scans_in(&dir, &mut current, &roster, owner);
        assert!(current.contention_before.is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_hours_scan_keeps_its_own_latest_pointer() {
        let dir = std::env::temp_dir().join(format!("culprit-reports-window-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        save(&dir, &fixture_report("20261013T080000", MINUTES_PER_DAY)).expect("save the day scan");
        save(&dir, &fixture_report("20261013T090000", 360)).expect("save the 6h scan");

        assert!(dir.join("latest-6h.json").exists());
        // The 6-hour scan doesn't take the 24-hour window's place.
        let id = |window: Option<u32>| latest(&dir, window).expect("read").expect("a report").snapshot.id;
        assert_eq!(id(Some(MINUTES_PER_DAY)), "20261013T080000");
        assert_eq!(id(Some(360)), "20261013T090000");
        assert_eq!(id(None), "20261013T090000");
        // An earlier scan that finishes later cannot replace the newer global or per-window pointer.
        save(&dir, &fixture_report("20261013T083000", 360)).unwrap();
        assert_eq!(id(None), "20261013T090000");
        assert_eq!(id(Some(360)), "20261013T090000");
        let summary = latest_summary(&dir, Some(360)).expect("6h summary");
        assert_eq!(summary.window_minutes, Some(360));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn latest_pointers_compare_scan_times_instead_of_id_spellings() {
        let dir = std::env::temp_dir().join(format!("culprit-reports-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let assert_latest = |expected: &str| {
            for window in [None, Some(60)] {
                assert_eq!(latest_summary(&dir, window).unwrap().id, expected);
                assert_eq!(latest(&dir, window).unwrap().unwrap().snapshot.id, expected);
            }
        };
        // A UTC ID without fractional digits sorts after every fractional ID in the same second.
        save(&dir, &fixture_report("20261021T100000Z", 60)).unwrap();
        save(&dir, &fixture_report("20261021T100000.500Z", 60)).unwrap();
        save(&dir, &fixture_report("20261021T100000.250Z", 60)).unwrap();
        assert_latest("20261021T100000.500Z");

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
        let mut report = fixture_report("20261018T100000", 60);
        let event = culprit_core::ChangeEvent::new(
            culprit_core::EventKind::Setting,
            culprit_core::EventSource::Database,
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
        prev.snapshot.bind_identity(culprit_core::DatabaseIdentity::server(
            prev.snapshot.server.engine.clone(),
            &prev.snapshot.server.database.clone(),
            "stream.invalid",
            5432,
            None,
        ));
        prev.snapshot.set_counters(vec![culprit_core::operations::OperationalCounter {
            kind: culprit_core::operations::OperationalCounterKind::StandbyConflicts,
            subject: "standby".into(),
            scope: culprit_core::FileScope::Database,
            count: 10.0,
            since: Some("2026-10-01T00:00:00Z".into()),
            last_event_at: None,
            before: None,
        }]);
        save(&dir, &prev).unwrap();

        // Corrupt workload and tables in the saved candidate: `load_snapshot` fails, while `apply_counter_baselines`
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
        apply_counter_baselines(&dir, &mut current, None);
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
