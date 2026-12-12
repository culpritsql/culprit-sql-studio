//! Portable storage, connections, replication, failures, and query-statistics dashboard tiles.

use culprit_check_kit::statement_handle::query_handle;
use culprit_check_kit::storage::{STORAGE_MIN_OPERATIONS, same_storage_population};
use culprit_model::{
    Capability, MetricKey, Profile, ServerInfo, Severity, catalog_key,
    file_kind::FileKind,
    format, i18n,
    resources::{
        FileIo, FileReference, FileScope, FileWriteOperation, IoAccounting, Replica, ReplicaRole, Signal, signal_id,
    },
    t,
    time::WorkloadKind,
    workload::{QueryStat, Workload},
};

use super::{
    ItemKindOutput, MetricFormat, TileItemOutput, TileKeyOutput, TileMetricOutput, TileOutput, TileStatusOutput,
    family_in, no_workload, severity_status, signal_status, signal_value,
};

pub struct TileFindingRef<'a> {
    pub id: &'a str,
    pub title: &'a str,
    pub severity: Severity,
    pub actionable: bool,
    pub fix_sql: Option<&'a culprit_model::SuggestedSql>,
}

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
pub fn coherent_latency(files: &[FileIo], log: bool) -> Option<(f64, Waited)> {
    let selected: Vec<_> = files
        .iter()
        .filter(|file| {
            (file.kind == FileKind::Log) == log
                && file.kind != FileKind::Other
                && if log { file.writes > 0.0 } else { file.reads > 0.0 }
        })
        .collect();
    let first = *selected.first()?;
    if selected.iter().any(|file| {
        accounting(file) != IoAccounting::StorageOperation
            || !same_storage_population(first, file)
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

fn io_context(file: &FileIo) -> String {
    let context = t!(
        "core.io.context",
        reads = t!("core.io.accounting", accounting = file.context.read.key()),
        writes = t!("core.io.accounting", accounting = file.context.write.key())
    );
    match &file.context.replica_id {
        Some(replica) => format!("{} {}", context, t!("core.io.replica", replica = replica)),
        None => context,
    }
}

pub struct StorageTileInput<'a> {
    pub files: &'a [FileIo],
    pub identities: culprit_model::resources::StorageIdentities<'a>,
    pub database: &'a str,
    pub profile: &'a Profile,
    pub missing_reason: String,
    pub collector_note: Option<String>,
    pub worst_finding: Option<TileFindingRef<'a>>,
    /// Maximum actionable finding severity for a given file reference.
    pub file_severity: &'a dyn Fn(&FileReference) -> Option<Severity>,
}

fn storage_item(input: &StorageTileInput<'_>, file: &FileIo, ordinal: usize) -> Option<(f64, TileItemOutput)> {
    let (average, _, operation) = waited_latency(file)?;
    let name = file_name(file, input.profile);
    let label = if file.scope == Some(FileScope::Server) {
        t!("view.dashboard.storage.whole_server", file = name)
    } else if file.scope == Some(FileScope::Database)
        && file.database.as_deref().is_none_or(|database| database == input.database)
    {
        t!("view.dashboard.storage.this_database", file = name)
    } else {
        name
    };
    let reference = file.reference();
    let identity = input.identities.key(&reference);
    let status = identity.as_ref().and_then(|_| (input.file_severity)(&reference)).map(severity_status);
    // Detached observations still have timings. Their row ordinal is only a display key.
    let id = identity.unwrap_or_else(|| format!("file-row-{ordinal}"));
    let mut item = TileItemOutput::new(ItemKindOutput::Signal, id, label);
    let latency = format::storage_latency(average);
    item.value = Some(if accounting(file) == IoAccounting::StorageOperation {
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
    });
    item.status = Some(status.unwrap_or(TileStatusOutput::Info));
    Some((average, item))
}

/// Storage-operation averages remain separate from the other native I/O accounting visible in each source row.
pub fn storage(input: StorageTileInput<'_>) -> TileOutput {
    let recorded = input.files;
    let files: Vec<&FileIo> = recorded.iter().filter(|file| waited_latency(file).is_some()).collect();
    if files.is_empty() {
        let mut tile = TileOutput::new(TileKeyOutput::Storage, TileStatusOutput::Unavailable, input.missing_reason);
        tile.detail = input.collector_note;
        return tile;
    }
    let (read, log) = (coherent_latency(recorded, false), coherent_latency(recorded, true));
    let flush = log.is_some_and(|(_, operation)| operation == Waited::Flush);
    let op = if flush { "flush" } else { "write" };
    let (status, takeaway) = match &input.worst_finding {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None => match (
            read.map(|(average, _)| format::storage_latency(average)),
            log.map(|(average, _)| format::storage_latency(average)),
        ) {
            (None, None) => (
                TileStatusOutput::Info,
                if files.iter().any(|file| accounting(file) != IoAccounting::StorageOperation) {
                    t!("view.dashboard.storage.native")
                } else if files.iter().any(|file| {
                    waited_latency(file).is_some_and(|(_, operations, _)| operations >= STORAGE_MIN_OPERATIONS)
                }) {
                    t!("view.dashboard.storage.mixed")
                } else {
                    t!("view.dashboard.storage.too_little")
                },
            ),
            (Some(read), None) => (TileStatusOutput::Info, t!("view.dashboard.storage.averages_read", read = read)),
            (None, Some(log)) => {
                (TileStatusOutput::Info, t!("view.dashboard.storage.averages_log", op = op, log = log))
            }
            (Some(read), Some(log)) => {
                (TileStatusOutput::Info, t!("view.dashboard.storage.averages_both", read = read, op = op, log = log))
            }
        },
    };
    let mut tile = TileOutput::new(TileKeyOutput::Storage, status, takeaway);
    if let Some((avg, _)) = read {
        tile.metrics.push(TileMetricOutput::measured(
            "read-ms",
            catalog_key!("view.dashboard.storage.metric.read"),
            Some(avg),
            MetricFormat::StorageLatency,
        ));
    }
    if let Some((avg, _)) = log {
        let label = if flush {
            catalog_key!("view.dashboard.storage.metric.log_flush")
        } else {
            catalog_key!("view.dashboard.storage.metric.log_write")
        };
        tile.metrics.push(TileMetricOutput::measured("log-write-ms", label, Some(avg), MetricFormat::StorageLatency));
    }
    let mut rows: Vec<_> = files
        .iter()
        .enumerate()
        .filter_map(|(ordinal, file)| storage_item(&input, file, ordinal).map(|(average, item)| (average, *file, item)))
        .collect();
    rows.sort_by(|a, b| b.0.total_cmp(&a.0));
    tile.detail = Some(
        rows.iter()
            .take(4)
            .map(|(_, file, _)| {
                format!("{}: {} {}", file_name(file, input.profile), file.coverage(input.database), io_context(file))
            })
            .collect::<Vec<_>>()
            .join("; "),
    );
    tile.items = rows.into_iter().map(|(_, _, item)| item).take(4).collect();
    tile
}

/// A pressure signal as a tile row: its label, value and grade.
pub fn signal_item(sig: &Signal) -> TileItemOutput {
    let mut item = TileItemOutput::new(ItemKindOutput::Signal, sig.key.clone(), sig.label.clone());
    item.value = Some(signal_value(sig));
    item.status = Some(signal_status(sig.status));
    item
}

pub struct ConnectionsTileInput<'a> {
    pub signals: Option<&'a [Signal]>,
    pub server_version: &'a str,
    pub profile: &'a Profile,
    pub collector_note: Option<String>,
    pub worst_finding: Option<TileFindingRef<'a>>,
    /// Engine-declared secondary connection signal keys to display on the tile.
    pub detail_signal_keys: &'a [&'a str],
}

pub fn connections(input: ConnectionsTileInput<'_>) -> TileOutput {
    let find_signal = |key: &MetricKey| input.signals.and_then(|s| s.iter().find(|sig| sig.key == key.as_str()));
    let rate = find_signal(&MetricKey::from_static(signal_id::NEW_CONNECTIONS));
    let used = find_signal(&MetricKey::from_static(signal_id::CONNECTIONS));
    if rate.is_none() && used.is_none() {
        let why = input.profile.missing_connection_signal_reason(input.server_version);
        let mut tile = TileOutput::new(TileKeyOutput::Connections, TileStatusOutput::Unavailable, why);
        tile.detail = input.collector_note;
        return tile;
    }
    let (status, takeaway) = match &input.worst_finding {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None => match rate {
            Some(r) if r.value >= 1.0 => {
                (TileStatusOutput::Info, t!("view.dashboard.connections.per_second", count = format::count(r.value)))
            }
            Some(r) => (
                TileStatusOutput::Info,
                t!("view.dashboard.connections.per_minute", count = format::count((r.value * 60.0).round())),
            ),
            None => (TileStatusOutput::Info, t!("view.dashboard.connections.no_rate")),
        },
    };
    let mut tile = TileOutput::new(TileKeyOutput::Connections, status, takeaway);
    if let Some(r) = rate {
        tile.metrics.push(if r.value >= 1.0 {
            TileMetricOutput::measured(
                "per-second",
                catalog_key!("view.dashboard.connections.metric.per_second"),
                Some(r.value),
                MetricFormat::Count,
            )
        } else {
            let per_minute = (r.value * 60.0).round();
            TileMetricOutput::measured(
                "per-minute",
                catalog_key!("view.dashboard.connections.metric.per_minute"),
                Some(per_minute),
                MetricFormat::Count,
            )
        });
    }
    if let Some(u) = used {
        let item = signal_item(u);
        if let Some(st @ (TileStatusOutput::Bad | TileStatusOutput::Watch)) = item.status {
            tile.status = tile.status.max(st);
        }
        tile.items.push(item);
    }
    for key in input.detail_signal_keys {
        if let Some(sig) = MetricKey::parse(key).ok().and_then(|key| find_signal(&key)) {
            tile.items.push(signal_item(sig));
        }
    }
    tile.items.truncate(4);
    tile
}

pub fn lag_text(r: &Replica) -> String {
    r.lag_seconds
        .map(|sec| t!("view.dashboard.replication.behind", duration = format::duration(sec * 1000.0)))
        .or_else(|| r.lag_bytes.map(|b| t!("view.dashboard.replication.log", size = format::bytes(b))))
        .or_else(|| r.state_words())
        .unwrap_or_else(|| t!("view.dashboard.replication.in_sync"))
}

pub struct ReplicationTileInput<'a> {
    pub replicas: &'a [Replica],
    pub server: &'a ServerInfo,
    pub profile: &'a Profile,
    pub empty_status: TileStatusOutput,
    pub empty_message: &'a str,
    pub collector_note: Option<String>,
    pub worst_finding: Option<TileFindingRef<'a>>,
    pub replica_severity: &'a dyn Fn(&str) -> Option<Severity>,
}

pub fn replication(input: ReplicationTileInput<'_>) -> TileOutput {
    let family = family_in(input.server, input.profile);
    if input.replicas.is_empty() {
        if let Some(note) = input.collector_note {
            let mut tile = TileOutput::new(
                TileKeyOutput::Replication,
                TileStatusOutput::Unavailable,
                t!("view.dashboard.replication.unreadable", family = family),
            );
            tile.detail = Some(note);
            return tile;
        }
        return TileOutput::new(
            TileKeyOutput::Replication,
            input.empty_status,
            i18n::t(input.empty_message, &[("family", family.into())]),
        );
    }
    let (status, takeaway) = match &input.worst_finding {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None => (
            TileStatusOutput::Info,
            t!(
                "view.dashboard.replication.recorded",
                n = input.replicas.len(),
                count = input.replicas.len().to_string()
            ),
        ),
    };
    let mut tile = TileOutput::new(TileKeyOutput::Replication, status, takeaway);
    let mut rows: Vec<&Replica> = input.replicas.iter().collect();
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
            let mut item = TileItemOutput::new(ItemKindOutput::Signal, r.name.clone(), label);
            item.value = Some(lag_text(r));
            item.status =
                Some((input.replica_severity)(&r.name).map(severity_status).unwrap_or(TileStatusOutput::Info));
            item
        })
        .collect();
    tile
}

pub fn logged_errors_tile(total: f64, findings: &[TileFindingRef<'_>]) -> TileOutput {
    let worst = findings.iter().filter(|f| f.actionable).max_by_key(|f| f.severity);
    let mut tile = TileOutput::new(
        TileKeyOutput::Failures,
        worst.map_or(TileStatusOutput::Info, |f| severity_status(f.severity)),
        worst.map_or_else(
            || t!("view.dashboard.failures.log_errors", count = format::count(total)),
            |f| f.title.to_string(),
        ),
    );
    tile.detail = Some(t!("view.dashboard.failures.log_detail"));
    tile.metrics.push(TileMetricOutput::measured(
        "records",
        catalog_key!("view.dashboard.failures.metric.log_records"),
        Some(total),
        MetricFormat::Count,
    ));
    tile.items = findings
        .iter()
        .take(4)
        .map(|f| {
            let mut item = TileItemOutput::new(ItemKindOutput::Finding, f.id, f.title);
            item.finding_id = Some(f.id.to_string());
            item.status = Some(if f.actionable { severity_status(f.severity) } else { TileStatusOutput::Info });
            item
        })
        .collect();
    tile
}

pub type UnfinishedRunCounts<'a, Query> = Vec<(&'a Query, f64)>;

pub struct FailuresTileInput<'a, P, C, V, W, T> {
    pub workload: Option<&'a Workload<P, C, V, W, T>>,
    pub server: &'a ServerInfo,
    pub profile: &'a Profile,
    pub counted_queries: UnfinishedRunCounts<'a, QueryStat<P, C, V, W, T>>,
    pub worst_finding: Option<TileFindingRef<'a>>,
    pub finding_for_query: &'a dyn Fn(&str) -> Option<TileFindingRef<'a>>,
}

pub fn failures<P, C, V, W, T>(input: FailuresTileInput<'_, P, C, V, W, T>) -> TileOutput {
    let family = family_in(input.server, input.profile);
    let Some(w) = input.workload else {
        return no_workload(TileKeyOutput::Failures, t!("view.dashboard.no_workload.failures"));
    };
    if input.counted_queries.is_empty() {
        let why = input.profile.missing_unfinished_runs_reason(
            w.kind() == Some(WorkloadKind::SlowLog),
            w.log.as_deref(),
            family,
        );
        return TileOutput::new(TileKeyOutput::Failures, TileStatusOutput::Unavailable, why);
    }
    let mut failing: Vec<_> = input
        .counted_queries
        .into_iter()
        .filter(|(_, u)| *u > 0.0)
        .map(|(q, u)| (q, u, if q.executions > 0.0 { (u / q.executions).min(1.0) } else { 1.0 }))
        .collect();
    failing.sort_by(|a, b| b.1.total_cmp(&a.1));
    let total: f64 = failing.iter().map(|f| f.1).sum();
    let window = w.window_phrase();
    let (status, takeaway) = match &input.worst_finding {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None if failing.is_empty() => (TileStatusOutput::Good, t!("view.dashboard.failures.none", window = &window)),
        None => {
            let runs = total.round() as usize;
            (
                TileStatusOutput::Info,
                t!("view.dashboard.failures.unfinished", n = runs, count = runs.to_string(), window = &window),
            )
        }
    };
    let mut tile = TileOutput::new(TileKeyOutput::Failures, status, takeaway);
    tile.metrics.push(TileMetricOutput::measured(
        "statements",
        catalog_key!("view.dashboard.failures.metric.statements"),
        Some(failing.len() as f64),
        MetricFormat::Integer,
    ));
    tile.metrics.push(TileMetricOutput::measured(
        "runs",
        catalog_key!("view.dashboard.failures.metric.unfinished"),
        Some(total),
        MetricFormat::Count,
    ));
    tile.items = failing
        .iter()
        .take(4)
        .map(|(q, unfinished, rate)| {
            let mut item = TileItemOutput::new(ItemKindOutput::Query, q.id.clone(), query_handle(q));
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
            let finding = (input.finding_for_query)(&q.id);
            item.finding_id = finding.as_ref().map(|f| f.id.to_string());
            item.status = Some(
                finding.filter(|f| f.actionable).map(|f| severity_status(f.severity)).unwrap_or(TileStatusOutput::Info),
            );
            item
        })
        .collect();
    tile
}

pub struct LockedCheckSummary<'a> {
    pub title: &'a str,
    pub missing: &'a [Capability],
}

pub struct StatisticsTileInput<'a, P, C, V, W, T> {
    pub server: &'a ServerInfo,
    pub workload: Option<&'a Workload<P, C, V, W, T>>,
    pub profile: &'a Profile,
    pub planned_count: usize,
    pub stats_findings: &'a [TileFindingRef<'a>],
    pub locked: &'a [LockedCheckSummary<'a>],
    /// Engine-supplied warning when the workload repository is near its storage cap.
    pub storage_full_warning: Option<String>,
    pub slow_log_note: Option<String>,
}

pub fn statistics<P, C, V, W, T>(input: StatisticsTileInput<'_, P, C, V, W, T>) -> TileOutput {
    let profile = input.profile;
    let locked = input.locked.len();
    let mut tile = match input.workload {
        None => {
            let missing = input.server.missing.iter().find(|m| m.capability.is_workload_source());
            let turn_on = missing.filter(|m| m.capability != Capability::QueryLog);
            let mut t = TileOutput::new(
                TileKeyOutput::Statistics,
                if turn_on.is_some() { TileStatusOutput::Bad } else { TileStatusOutput::Unavailable },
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
                    let mut item = TileItemOutput::new(
                        ItemKindOutput::Capability,
                        m.capability.id(),
                        m.capability.label_for_profile(Some(profile)),
                    );
                    item.value = Some(t!("view.dashboard.statistics.off"));
                    item.status = Some(TileStatusOutput::Bad);
                    item
                })
                .collect();
            t
        }
        Some(w) => {
            let window = w.window_phrase();
            let mut status = TileStatusOutput::Good;
            let (n, count, with_plans) =
                (w.query_count as usize, (w.query_count as usize).to_string(), input.planned_count.to_string());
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
                status = TileStatusOutput::Watch;
                takeaway = warning;
            }
            let short = if w.log.is_some() { !w.window_unknown() } else { !w.is_windowed() };
            if short && w.measurement_hours().is_some_and(|hours| hours < 1.0) {
                status = status.max(TileStatusOutput::Watch);
                takeaway = if w.log.is_some() {
                    t!("view.dashboard.statistics.thin_log", window = &window)
                } else {
                    t!("view.dashboard.statistics.thin", source = w.source_name(), window = &window)
                };
            }
            if let Some(worst) = input.stats_findings.iter().rev().max_by_key(|f| f.severity) {
                status = status.max(if worst.severity >= Severity::Medium {
                    TileStatusOutput::Watch
                } else {
                    TileStatusOutput::Info
                });
                if status >= TileStatusOutput::Watch && worst.severity >= Severity::Medium {
                    takeaway = format!("{}.", worst.title.trim_end_matches('.'));
                }
            }
            let mut t = TileOutput::new(TileKeyOutput::Statistics, status, takeaway);
            if w.kind() == Some(WorkloadKind::SlowLog) {
                t.detail = input.slow_log_note;
            }
            t.metrics = vec![
                TileMetricOutput::measured(
                    "queries",
                    catalog_key!("view.dashboard.metric.queries"),
                    Some(w.query_count),
                    MetricFormat::Count,
                ),
                TileMetricOutput::measured(
                    "plans",
                    catalog_key!("view.dashboard.metric.with_plans"),
                    Some(input.planned_count as f64),
                    MetricFormat::Integer,
                ),
                TileMetricOutput::measured(
                    "window-hours",
                    catalog_key!("view.dashboard.metric.covers"),
                    w.measurement_hours(),
                    MetricFormat::Hours,
                ),
            ];
            t.items = input
                .stats_findings
                .iter()
                .map(|f| {
                    let mut item = TileItemOutput::new(ItemKindOutput::Finding, f.id, f.title);
                    item.status = Some(severity_status(f.severity));
                    item.finding_id = Some(f.id.to_string());
                    item
                })
                .collect();
            t.fix_sql = input.stats_findings.first().and_then(|f| f.fix_sql).cloned();
            t
        }
    };
    tile.metrics.push(TileMetricOutput::measured(
        "locked",
        catalog_key!("view.dashboard.statistics.metric.locked"),
        Some(locked as f64),
        MetricFormat::Integer,
    ));
    if locked > 0 && tile.detail.is_none() {
        let needs: Vec<String> = {
            let mut caps: Vec<String> = input
                .locked
                .iter()
                .flat_map(|l| l.missing.iter().map(|c| c.label_for_profile(Some(profile))))
                .collect();
            caps.sort_unstable();
            caps.dedup();
            caps
        };
        tile.detail = Some(t!(
            "view.dashboard.statistics.locked",
            n = locked,
            count = locked.to_string(),
            checks = format::list(&input.locked.iter().map(|l| l.title.to_string()).take(3).collect::<Vec<_>>()),
            capabilities = format::list(&needs)
        ));
    }
    tile
}
