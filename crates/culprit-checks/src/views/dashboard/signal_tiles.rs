//! Portable storage, connections, replication, failures, and query-statistics dashboard tiles.

use culprit_check_kit::own_policies::NoReplication;
use culprit_check_kit::statement_handle::query_handle;
use culprit_check_kit::storage::STORAGE_MIN_OPERATIONS;
use culprit_model::{
    Capability, MeasurementScope, MetricKey, Profile, ServerInfo, Severity, catalog_key,
    file_kind::FileKind,
    finding::{DashboardSignalSlot, StorageReading},
    format, i18n,
    resources::{FileIo, FileScope, FileWriteOperation, IoAccounting, Replica, ReplicaRole, Signal, signal_id},
    t,
    time::WorkloadKind,
    workload::Workload,
};

use super::evidence::{DashboardFindings, DashboardQueries};
use super::{family_in, no_workload, severity_status, signal_status, signal_value};
use culprit_model::reports::dashboard::{ItemKind, MetricFormat, Tile, TileItem, TileKey, TileMetric, TileStatus};

/// What a file is waited on for: reads of data, writes or flushes of the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waited {
    Read,
    Write,
    Flush,
}

pub fn file_name(f: &FileIo, profile: &Profile) -> String {
    profile.storage_file_label(f.kind, f.database.as_deref(), &f.name)
}

fn flushes(f: &FileIo) -> bool {
    f.write_operation == Some(FileWriteOperation::Flush)
}

/// The latency a file is waited on for (reads of data, writes of the log) and how many operations it averages.
pub fn waited_latency(f: &FileIo) -> Option<(f64, f64, Waited)> {
    let measured = if f.kind == FileKind::Log {
        let op = if flushes(f) { Waited::Flush } else { Waited::Write };
        f.avg_write_ms().map(|avg| (avg, f.writes, op))
    } else {
        f.avg_read_ms().map(|avg| (avg, f.reads, Waited::Read))
    };
    measured.filter(|(average, operations, _)| {
        f.context.is_valid() && average.is_finite() && *average >= 0.0 && operations.is_finite()
    })
}

fn accounting(file: &FileIo) -> IoAccounting {
    if file.kind == FileKind::Log { file.context.write } else { file.context.read }
}

/// A common label cannot stand for different replicas, reset windows, accounting units or write operations.
pub fn coherent_latency<'a>(files: impl IntoIterator<Item = &'a FileIo>, log: bool) -> Option<(f64, Waited)> {
    let selected: Vec<_> = files
        .into_iter()
        .filter(|file| {
            (file.kind == FileKind::Log) == log
                && file.kind != FileKind::Other
                && if log { file.writes > 0.0 } else { file.reads > 0.0 }
        })
        .collect();
    let first = *selected.first()?;
    if selected.iter().any(|file| {
        accounting(file) != IoAccounting::StorageOperation
            || !first.same_population(file)
            || waited_latency(file).is_none()
    }) {
        return None;
    }
    let mut operations = 0.0;
    let mut milliseconds = 0.0;
    for file in selected {
        operations += if log { file.writes } else { file.reads };
        milliseconds += if log { file.write_ms? } else { file.read_ms? };
    }
    if !operations.is_finite() || !milliseconds.is_finite() || operations < STORAGE_MIN_OPERATIONS {
        return None;
    }
    let (_, _, operation) = waited_latency(first)?;
    Some((milliseconds / operations, operation))
}

/// How far a file's counters reach, seen from the tile's database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    Server,
    ThisDatabase,
    /// Another database's files (named in their label) or files without a recorded scope.
    Other,
}

fn reach(input: &StorageTileInput<'_>, file: &FileIo) -> Reach {
    match file.scope {
        Some(FileScope::Server) => Reach::Server,
        Some(FileScope::Database) if file.database.as_deref().is_none_or(|database| database == input.database) => {
            Reach::ThisDatabase
        }
        _ => Reach::Other,
    }
}

/// The one reach every listed file shares, if they share one.
fn shared_reach(input: &StorageTileInput<'_>, files: &[&FileIo]) -> Option<Reach> {
    let first = reach(input, files.first()?);
    files.iter().all(|file| reach(input, file) == first).then_some(first)
}

/// Where the listed files' counters come from, in one line: since when they count, how far they reach when they all
/// reach as far (otherwise each row says it) and, for a native replica's counters, which replica. Each distinct fact is
/// said once, however many rows share it. A row's own accounting unit is in its value; `native` adds that these
/// timings are not disk speed.
fn coverage_line(files: &[&FileIo], reach: Option<Reach>, native: bool, taken_at: &str) -> String {
    fn distinct(values: impl Iterator<Item = String>) -> Vec<String> {
        let mut seen = Vec::new();
        for value in values {
            if !seen.contains(&value) {
                seen.push(value);
            }
        }
        seen
    }
    let dates = distinct(
        files.iter().filter_map(|file| file.stats_reset.as_deref()).map(|at| format::friendly_date(at, taken_at)),
    );
    let unknown = files.iter().any(|file| file.stats_reset.is_none());
    let period = match (dates.is_empty(), unknown) {
        (false, false) => "since",
        (false, true) => "mixed",
        (true, _) => "unknown",
    };
    let scope = match reach {
        Some(Reach::Server) => "server",
        Some(Reach::ThisDatabase) => "database",
        Some(Reach::Other) | None => "rows",
    };
    let replicas = distinct(files.iter().filter_map(|file| file.context.replica_id.clone()));
    t!(
        "view.dashboard.storage.coverage",
        period = period,
        dates = format::list(&dates),
        scope = scope,
        replica = if replicas.is_empty() { "none" } else { "some" },
        replicas = format::list(&replicas),
        native = if native { "yes" } else { "no" }
    )
}

impl super::evidence::DashboardReadings<'_> {
    pub fn storage(
        &self,
        findings: &DashboardFindings<'_>,
        identities: culprit_model::resources::StorageIdentities<'_>,
    ) -> Tile {
        storage(StorageTileInput {
            files: self.files(),
            read: coherent_latency(self.measured_files(), false),
            log: coherent_latency(self.measured_files(), true),
            identities,
            database: &self.server.database,
            taken_at: self.taken_at,
            profile: self.access.profile(),
            reading: self.storage_reading(findings),
            collector_note: self.collector_note(&[
                culprit_model::coverage::sources::FILE_LATENCY,
                "storage",
                "files",
                "signals",
            ]),
            findings,
        })
    }

    fn files(&self) -> &[FileIo] {
        self.pressure.map_or(&[][..], |pressure| pressure.files.as_slice())
    }

    /// The listed files and the others added up, for an average over all of them.
    fn measured_files(&self) -> impl Iterator<Item = &FileIo> {
        self.pressure.into_iter().flat_map(|pressure| pressure.measured_files())
    }

    /// The one sentence about storage. The dashboard's tile leads with it and [`culprit_model::finding::Summary`] carries
    /// it to the views that list the files.
    pub fn storage_reading(&self, findings: &DashboardFindings<'_>) -> StorageReading {
        let profile = self.access.profile();
        let files = self.files();
        let timed = || files.iter().filter(|file| waited_latency(file).is_some());
        if timed().next().is_none() {
            let text = profile.missing_storage_latency_reason(
                self.wait_policy.io_timing_disabled(self.settings),
                self.server.has(culprit_model::Capability::PerformanceSchema),
                family_in(self.server, profile),
            );
            return StorageReading { status: TileStatus::Unavailable, text };
        }
        if let Some(f) = findings.worst(DashboardSignalSlot::SlowStorage) {
            return StorageReading { status: severity_status(f.severity), text: f.sentence() };
        }
        let read = coherent_latency(self.measured_files(), false).map(|(average, _)| format::storage_latency(average));
        let log = coherent_latency(self.measured_files(), true).map(|(average, waited)| {
            (format::storage_latency(average), if waited == Waited::Flush { "flush" } else { "write" })
        });
        let text = match (read, log) {
            (Some(read), None) => t!("view.dashboard.storage.averages_read", read = read),
            (None, Some((log, op))) => t!("view.dashboard.storage.averages_log", op = op, log = log),
            (Some(read), Some((log, op))) => {
                t!("view.dashboard.storage.averages_both", read = read, op = op, log = log)
            }
            (None, None) if timed().any(|file| accounting(file) != IoAccounting::StorageOperation) => {
                // The highest recorded average, as its row words it: not disk speed, so nothing here grades it.
                let highest = timed()
                    .filter_map(|file| latency_words(file).map(|(average, value)| (average, value, file)))
                    .reduce(|best, next| if next.0.total_cmp(&best.0).is_gt() { next } else { best });
                let (file, value) =
                    highest.map_or_else(Default::default, |(_, value, file)| (file_name(file, profile), value));
                t!("view.dashboard.storage.highest", file = file, value = value)
            }
            (None, None)
                if timed().any(|file| {
                    waited_latency(file).is_some_and(|(_, operations, _)| operations >= STORAGE_MIN_OPERATIONS)
                }) =>
            {
                t!("view.dashboard.storage.mixed")
            }
            (None, None) => t!("view.dashboard.storage.too_little"),
        };
        StorageReading { status: TileStatus::Info, text }
    }
}

struct StorageTileInput<'a> {
    pub files: &'a [FileIo],
    /// The average read of all data files, and the average write of all logs.
    pub read: Option<(f64, Waited)>,
    pub log: Option<(f64, Waited)>,
    pub identities: culprit_model::resources::StorageIdentities<'a>,
    pub database: &'a str,
    /// When the scan ran: dates read relative to it.
    pub taken_at: &'a str,
    pub profile: &'a Profile,
    pub reading: StorageReading,
    pub collector_note: Option<String>,
    pub findings: &'a DashboardFindings<'a>,
}

/// A file's average as its row words it, in the file's own accounting unit.
fn latency_words(file: &FileIo) -> Option<(f64, String)> {
    let (average, _, operation) = waited_latency(file)?;
    let latency = format::storage_latency(average);
    let words = if accounting(file) == IoAccounting::StorageOperation {
        match operation {
            Waited::Read => t!("view.dashboard.storage.per_read", latency = latency),
            Waited::Write => t!("view.dashboard.storage.per_write", latency = latency),
            Waited::Flush => t!("view.dashboard.storage.per_flush", latency = latency),
        }
    } else {
        t!(
            "view.dashboard.storage.native_average",
            latency = latency,
            accounting = t!("core.io.accounting", accounting = accounting(file).key())
        )
    };
    Some((average, words))
}

/// A file's row. `scoped`: the listed files reach differently, so each row says how far its counters reach; when
/// they all reach as far, the coverage line says it once.
fn storage_item(input: &StorageTileInput<'_>, file: &FileIo, scoped: bool) -> Option<TileItem> {
    let (_, value) = latency_words(file)?;
    let label = file_name(file, input.profile);
    let scope = match reach(input, file) {
        Reach::Server => Some(MeasurementScope::Server),
        Reach::ThisDatabase => Some(MeasurementScope::Database),
        _ => None,
    }
    .filter(|_| scoped);
    let reference = file.reference();
    let status = input.findings.file_severity(&reference).map(severity_status);
    let mut item = TileItem::new(ItemKind::Signal, input.identities.key(&reference)?, label).named("file");
    item.value = Some(value);
    item.status = Some(status.unwrap_or(TileStatus::Info));
    item.scope = scope;
    Some(item)
}

/// Storage-operation averages remain separate from the other native I/O accounting visible in each source row.
fn storage(input: StorageTileInput<'_>) -> Tile {
    let files: Vec<&FileIo> = input.files.iter().filter(|file| waited_latency(file).is_some()).collect();
    if files.is_empty() {
        let mut tile = Tile::new(TileKey::Storage, input.reading.status, input.reading.text);
        tile.detail = input.collector_note;
        return tile;
    }
    // The rows shown are the four slowest files; how far their counters reach is said per row only when it differs.
    let mut ranked: Vec<(f64, &FileIo)> =
        files.iter().filter_map(|file| waited_latency(file).map(|(average, _, _)| (average, *file))).collect();
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
    ranked.truncate(4);
    let shown: Vec<&FileIo> = ranked.iter().map(|(_, file)| *file).collect();
    let reach = shared_reach(&input, &shown);
    let rows: Vec<_> = shown.iter().filter_map(|file| storage_item(&input, file, reach.is_none())).collect();
    let native = files.iter().any(|file| accounting(file) != IoAccounting::StorageOperation);
    let mut tile = Tile::new(TileKey::Storage, input.reading.status, input.reading.text);
    if let Some((avg, _)) = input.read {
        tile.metrics.push(TileMetric::measured(
            "read-ms",
            catalog_key!("view.dashboard.storage.metric.read"),
            Some(avg),
            MetricFormat::StorageLatency,
        ));
    }
    if let Some((avg, operation)) = input.log {
        let label = if operation == Waited::Flush {
            catalog_key!("view.dashboard.storage.metric.log_flush")
        } else {
            catalog_key!("view.dashboard.storage.metric.log_write")
        };
        tile.metrics.push(TileMetric::measured("log-write-ms", label, Some(avg), MetricFormat::StorageLatency));
    }
    tile.detail = Some(coverage_line(&shown, reach, native, input.taken_at));
    tile.items = rows;
    tile
}

/// Pressure signals as tile rows: each names its signal, with its value and grade, and carries how far its counters
/// reach as a typed scope rather than in its label. When every row counts the whole server, the scope is returned for
/// the tile to state once and the rows leave it out.
pub(super) fn signal_rows<'a>(
    signals: impl IntoIterator<Item = &'a Signal>,
) -> (Vec<TileItem>, Option<MeasurementScope>) {
    let listed: Vec<(&Signal, Option<String>)> =
        signals.into_iter().map(|sig| (sig, crate::health::label_within_server(sig))).collect();
    let whole_server = !listed.is_empty() && listed.iter().all(|(_, within)| within.is_some());
    let items = listed
        .into_iter()
        .map(|(sig, within)| {
            let scope = within.is_some().then_some(MeasurementScope::Server).filter(|_| !whole_server);
            let mut item = TileItem::new(
                ItemKind::Signal,
                sig.key.clone(),
                within.unwrap_or_else(|| sig.recorded_label().to_string()),
            );
            item.value = Some(signal_value(sig));
            item.status = Some(signal_status(sig.status));
            item.scope = scope;
            item
        })
        .collect();
    (items, whole_server.then_some(MeasurementScope::Server))
}

pub(super) struct ConnectionsTileInput<'a> {
    pub signals: Option<&'a [Signal]>,
    pub server_version: &'a str,
    pub profile: &'a Profile,
    pub collector_note: Option<String>,
    pub findings: &'a DashboardFindings<'a>,
    /// Engine-declared secondary connection signal keys to display on the tile.
    pub detail_signal_keys: &'a [&'a str],
}

pub(super) fn connections(input: ConnectionsTileInput<'_>) -> Tile {
    let find_signal = |key: &MetricKey| input.signals.and_then(|s| s.iter().find(|sig| sig.key == key.as_str()));
    let rate = find_signal(&MetricKey::from_static(signal_id::NEW_CONNECTIONS));
    let used = find_signal(&MetricKey::from_static(signal_id::CONNECTIONS));
    if rate.is_none() && used.is_none() {
        let why = input.profile.missing_connection_signal_reason(input.server_version);
        let mut tile = Tile::new(TileKey::Connections, TileStatus::Unavailable, why);
        tile.detail = input.collector_note;
        return tile;
    }
    let churn = input.findings.worst(DashboardSignalSlot::ConnectionChurn);
    // The share in use leads only when nothing else does; its row would then say the takeaway again.
    let leads_with_share =
        used.filter(|u| churn.is_none() && rate.is_none() && u.unit == culprit_model::resources::SignalUnit::Percent);
    let (status, takeaway) = match churn {
        Some(f) => (severity_status(f.severity), f.sentence()),
        None => match rate {
            Some(r) if r.value >= 1.0 => {
                (TileStatus::Info, t!("view.dashboard.connections.per_second", count = format::count(r.value)))
            }
            Some(r) => (
                TileStatus::Info,
                t!("view.dashboard.connections.per_minute", count = format::count((r.value * 60.0).round())),
            ),
            // Without a rate, the share of allowed connections in use is the number to lead with.
            None => match leads_with_share {
                Some(u) => (TileStatus::Info, t!("view.dashboard.connections.in_use", share = signal_value(u))),
                None => (TileStatus::Info, t!("view.dashboard.connections.no_rate")),
            },
        },
    };
    let mut tile = Tile::new(TileKey::Connections, status, takeaway);
    // Whoever looks for room for more connections has to read why the share in use isn't here.
    tile.detail = input.collector_note.filter(|_| used.is_none());
    if let Some(r) = rate {
        tile.metrics.push(if r.value >= 1.0 {
            TileMetric::measured(
                "per-second",
                catalog_key!("view.dashboard.connections.metric.per_second"),
                Some(r.value),
                MetricFormat::Count,
            )
        } else {
            let per_minute = (r.value * 60.0).round();
            TileMetric::measured(
                "per-minute",
                catalog_key!("view.dashboard.connections.metric.per_minute"),
                Some(per_minute),
                MetricFormat::Count,
            )
        });
    }
    if let Some(st @ (TileStatus::Bad | TileStatus::Watch)) = used.map(|u| signal_status(u.status)) {
        tile.status = tile.status.max(st);
    }
    let listed = used
        .filter(|_| leads_with_share.is_none())
        .into_iter()
        .chain(
            input
                .detail_signal_keys
                .iter()
                .filter_map(|key| MetricKey::parse(key).ok().and_then(|key| find_signal(&key))),
        )
        .take(4);
    (tile.items, tile.scope) = signal_rows(listed);
    tile
}

pub fn lag_text(r: &Replica) -> String {
    r.lag_seconds
        .map(|sec| t!("view.dashboard.replication.behind", duration = format::duration(sec * 1000.0)))
        .or_else(|| r.lag_bytes.map(|b| t!("view.dashboard.replication.log", size = format::bytes(b))))
        .or_else(|| r.state_words())
        .unwrap_or_else(|| t!("view.dashboard.replication.in_sync"))
}

pub(super) fn replication(
    readings: &super::evidence::DashboardReadings<'_>,
    findings: &DashboardFindings<'_>,
    none: &NoReplication,
) -> Tile {
    let family = family_in(readings.server, readings.access.profile());
    let replicas = readings.pressure.map_or(&[][..], |pressure| pressure.replicas.as_slice());
    if replicas.is_empty() {
        if let Some(note) = readings.collector_note(&[culprit_model::coverage::sources::REPLICATION]) {
            let mut tile = Tile::new(
                TileKey::Replication,
                TileStatus::Unavailable,
                t!("view.dashboard.replication.unreadable", family = family),
            );
            tile.detail = Some(note);
            return tile;
        }
        return Tile::new(TileKey::Replication, none.status, i18n::t(none.words, &[("family", family.into())]));
    }
    let (status, takeaway) = match findings.worst(DashboardSignalSlot::ReplicaLag) {
        Some(f) => (severity_status(f.severity), f.sentence()),
        None => (
            TileStatus::Info,
            t!(
                "view.dashboard.replication.recorded",
                n = replicas.len(),
                count = format::digits(replicas.len().to_string())
            ),
        ),
    };
    let mut tile = Tile::new(TileKey::Replication, status, takeaway);
    let mut rows: Vec<&Replica> = replicas.iter().collect();
    rows.sort_by(|a, b| {
        b.lag_seconds
            .unwrap_or(0.0)
            .total_cmp(&a.lag_seconds.unwrap_or(0.0))
            .then(b.lag_bytes.unwrap_or(0.0).total_cmp(&a.lag_bytes.unwrap_or(0.0)))
    });
    tile.items = rows
        .into_iter()
        .take(4)
        .map(|r| {
            let label = match r.role {
                ReplicaRole::Replica => t!("view.dashboard.replication.replica", name = &r.name),
                ReplicaRole::ThisServer => t!("view.dashboard.replication.this_server", name = &r.name),
                ReplicaRole::Slot => t!("view.dashboard.replication.slot", name = &r.name),
            };
            let mut item = TileItem::new(ItemKind::Signal, r.name.clone(), label);
            item.value = Some(lag_text(r));
            item.status = Some(findings.replica_severity(&r.name).map(severity_status).unwrap_or(TileStatus::Info));
            item
        })
        .collect();
    tile
}

pub(super) fn logged_errors_tile(total: f64, findings: &DashboardFindings<'_>) -> Tile {
    let findings = findings.slot(DashboardSignalSlot::LoggedErrors);
    let worst = findings.iter().filter(|f| f.actionable).max_by_key(|f| f.severity);
    let mut tile = Tile::new(
        TileKey::Failures,
        worst.map_or(TileStatus::Info, |f| severity_status(f.severity)),
        worst.map_or_else(
            || t!("view.dashboard.failures.log_errors", count = format::count(total)),
            |f| f.title.to_string(),
        ),
    );
    tile.detail = Some(t!("view.dashboard.failures.log_detail"));
    tile.metrics.push(TileMetric::measured(
        "records",
        catalog_key!("view.dashboard.failures.metric.log_records"),
        Some(total),
        MetricFormat::Count,
    ));
    tile.items = findings
        .iter()
        .take(4)
        .map(|f| {
            let mut item = TileItem::new(ItemKind::Finding, f.id, f.title.to_string());
            item.finding_id = Some(f.id.to_string());
            item.status = Some(if f.actionable { severity_status(f.severity) } else { TileStatus::Info });
            item
        })
        .collect();
    tile
}

pub(super) struct FailuresTileInput<'a, P, C, V, W> {
    pub queries: &'a DashboardQueries<'a, P, C, V, W>,
    pub server: &'a ServerInfo,
    pub profile: &'a Profile,
    pub findings: &'a DashboardFindings<'a>,
}

pub(super) fn failures<P, C: AsRef<culprit_model::workload::QueryCosts>, V, W>(
    input: FailuresTileInput<'_, P, C, V, W>,
) -> Tile {
    let family = family_in(input.server, input.profile);
    let Some(w) = input.queries.workload else {
        return no_workload(TileKey::Failures, t!("view.dashboard.no_workload.failures"));
    };
    let mut counted = input
        .queries
        .rows
        .iter()
        .filter_map(|row| {
            let count = row.query.costs.as_ref()?.as_ref().unfinished()?;
            Some((row.query, count))
        })
        .peekable();
    if counted.peek().is_none() {
        let why = input.profile.missing_unfinished_runs_reason(
            w.kind() == Some(WorkloadKind::SlowLog),
            w.log.as_deref(),
            family,
        );
        return Tile::new(TileKey::Failures, TileStatus::Unavailable, why);
    }
    let mut failing: Vec<_> = counted
        .filter(|(_, u)| *u > 0.0)
        .map(|(q, u)| (q, u, if q.executions > 0.0 { (u / q.executions).min(1.0) } else { 1.0 }))
        .collect();
    failing.sort_by(|a, b| b.1.total_cmp(&a.1));
    let total: f64 = failing.iter().map(|f| f.1).sum();
    let window = w.window_phrase();
    let (status, takeaway) = match input.findings.worst(DashboardSignalSlot::FailingQuery) {
        Some(f) => (severity_status(f.severity), f.sentence()),
        None if failing.is_empty() => (TileStatus::Good, t!("view.dashboard.failures.none", window = &window)),
        None => {
            let runs = total.round() as usize;
            (
                TileStatus::Info,
                t!(
                    "view.dashboard.failures.unfinished",
                    n = runs,
                    count = format::digits(runs.to_string()),
                    window = &window
                ),
            )
        }
    };
    let mut tile = Tile::new(TileKey::Failures, status, takeaway);
    tile.metrics.push(TileMetric::measured(
        "statements",
        catalog_key!("view.dashboard.failures.metric.statements"),
        Some(failing.len() as f64),
        MetricFormat::Integer,
    ));
    tile.metrics.push(TileMetric::measured(
        "runs",
        catalog_key!("view.dashboard.failures.metric.unfinished"),
        Some(total),
        MetricFormat::Count,
    ));
    tile.items = failing
        .iter()
        .take(4)
        .map(|(q, unfinished, rate)| {
            let mut item =
                TileItem::new(ItemKind::Query, q.id.clone(), query_handle(q, input.queries.grammar)).named("query");
            item.query_id = Some(q.id.clone());
            item.value = Some(if *unfinished < 5.0 {
                t!(
                    "view.dashboard.failures.runs_of",
                    failed = format::count(*unfinished),
                    runs = format::count(q.executions.max(*unfinished))
                )
            } else if *rate >= 0.999 {
                t!("view.dashboard.failures.every_run")
            } else {
                t!("view.dashboard.failures.of_runs", share = format::percent(*rate))
            });
            item.share = Some(*rate);
            let finding = input.findings.failure(&q.id);
            item.finding_id = finding.as_ref().map(|f| f.id.to_string());
            item.status =
                Some(finding.filter(|f| f.actionable).map(|f| severity_status(f.severity)).unwrap_or(TileStatus::Info));
            item
        })
        .collect();
    tile
}

pub struct LockedCheckSummary<'a> {
    pub title: &'a str,
    pub missing: &'a [Capability],
}

pub(super) struct StatisticsTileInput<'a, P, C, V, W> {
    pub server: &'a ServerInfo,
    pub workload: Option<&'a Workload<P, C, V, W>>,
    pub profile: &'a Profile,
    pub planned_count: usize,
    pub findings: &'a DashboardFindings<'a>,
    pub locked: &'a [LockedCheckSummary<'a>],
    /// Engine-supplied warning when the workload repository is near its storage cap.
    pub storage_full_warning: Option<i18n::Message>,
    pub slow_log_note: Option<String>,
}

pub(super) fn statistics<P, C, V, W>(input: StatisticsTileInput<'_, P, C, V, W>) -> Tile {
    let profile = input.profile;
    let locked = input.locked.len();
    let mut tile = match input.workload {
        None => {
            let missing = input.server.missing.iter().find(|m| m.capability.is_workload_source());
            let turn_on = missing.filter(|m| m.capability != Capability::QueryLog);
            let mut t = Tile::new(
                TileKey::Statistics,
                if turn_on.is_some() { TileStatus::Bad } else { TileStatus::Unavailable },
                match missing {
                    Some(m) => t!("view.dashboard.statistics.no_history_because", reason = m.reason.clone()),
                    None => t!("view.dashboard.statistics.no_history", family = family_in(input.server, profile)),
                },
            );
            t.detail = Some(if turn_on.is_some() {
                t!("view.dashboard.statistics.turn_on_detail")
            } else {
                t!("view.dashboard.statistics.no_history_detail")
            });
            t.fix_sql = turn_on
                .and_then(|m| m.action.as_ref())
                .map(|action| culprit_model::SuggestedSql::advice(action.sql.clone()));
            t.items = input
                .server
                .missing
                .iter()
                .filter(|m| m.capability.is_workload_source() && m.capability != Capability::QueryLog)
                .map(|m| {
                    let mut item = TileItem::new(
                        ItemKind::Capability,
                        m.capability.id(),
                        m.capability.label_for_profile(Some(profile)),
                    );
                    item.value = Some(t!("view.dashboard.statistics.off"));
                    item.status = Some(TileStatus::Bad);
                    item
                })
                .collect();
            t
        }
        Some(w) => {
            let window = w.window_phrase();
            let mut status = TileStatus::Good;
            let n = w.query_count as usize;
            let (count, with_plans) = (format::digits(n.to_string()), format::digits(input.planned_count.to_string()));
            let mut takeaway = if w.log.is_some() {
                t!(
                    "view.dashboard.statistics.log_covers",
                    n = n,
                    window = &window,
                    count = &count,
                    planned = &with_plans
                )
            } else {
                t!(
                    "view.dashboard.statistics.source_covers",
                    n = n,
                    source = w.source_name(),
                    window = &window,
                    count = &count,
                    planned = &with_plans
                )
            };
            if let Some(warning) = input.storage_full_warning {
                status = TileStatus::Watch;
                takeaway = warning.render();
            }
            let short = if w.log.is_some() { !w.window_unknown() } else { !w.is_windowed() };
            if short && w.measurement_hours().is_some_and(|hours| hours < 1.0) {
                status = status.max(TileStatus::Watch);
                takeaway = if w.log.is_some() {
                    t!("view.dashboard.statistics.thin_log", window = &window)
                } else {
                    t!("view.dashboard.statistics.thin", source = w.source_name(), window = &window)
                };
            }
            if let Some(worst) = input.findings.statistics.iter().rev().max_by_key(|f| f.severity) {
                status =
                    status.max(if worst.severity >= Severity::Medium { TileStatus::Watch } else { TileStatus::Info });
                if status >= TileStatus::Watch && worst.severity >= Severity::Medium {
                    takeaway = worst.sentence();
                }
            }
            let mut t = Tile::new(TileKey::Statistics, status, takeaway);
            if w.kind() == Some(WorkloadKind::SlowLog) {
                t.detail = input.slow_log_note;
            }
            t.metrics = vec![
                TileMetric::measured(
                    "queries",
                    catalog_key!("view.dashboard.metric.queries"),
                    Some(w.query_count),
                    MetricFormat::Count,
                ),
                TileMetric::measured(
                    "plans",
                    catalog_key!("view.dashboard.metric.with_plans"),
                    Some(input.planned_count as f64),
                    MetricFormat::Integer,
                ),
                TileMetric::measured(
                    "window-hours",
                    catalog_key!("view.dashboard.metric.covers"),
                    w.measurement_hours(),
                    MetricFormat::Hours,
                ),
            ];
            t.items = input
                .findings
                .statistics
                .iter()
                .map(|f| {
                    let mut item = TileItem::new(ItemKind::Finding, f.id, f.title.to_string());
                    item.status = Some(severity_status(f.severity));
                    item.finding_id = Some(f.id.to_string());
                    item
                })
                .collect();
            t.fix_sql = input.findings.statistics.first().and_then(|f| f.fix_sql).cloned();
            t
        }
    };
    tile.metrics.push(TileMetric::measured(
        "locked",
        catalog_key!("view.dashboard.statistics.metric.locked"),
        Some(locked as f64),
        MetricFormat::Integer,
    ));
    if locked > 0 && tile.detail.is_none() {
        // The list reads in the order of its words, so a recording has to see them too.
        let label = |capability: &Capability| capability.label_for_profile(Some(profile));
        let mut needs: Vec<_> = input
            .locked
            .iter()
            .flat_map(|check| check.missing)
            .map(|capability| (i18n::paused(|| label(capability)), capability))
            .collect();
        needs.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        needs.dedup_by(|a, b| a.0 == b.0);
        let needs: Vec<_> = needs.into_iter().map(|(_, capability)| label(capability)).collect();
        tile.detail = Some(t!(
            "view.dashboard.statistics.locked",
            n = locked,
            count = format::digits(locked.to_string()),
            checks = format::list(&input.locked.iter().map(|l| l.title.to_string()).take(3).collect::<Vec<_>>()),
            capabilities = format::list(&needs)
        ));
    }
    tile
}

#[cfg(test)]
mod tests;
