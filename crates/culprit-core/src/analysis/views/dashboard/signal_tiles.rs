//! The dashboard's storage, connections, replication and failing-queries tiles: one sentence each from the server's signals.

use super::{
    Capability, DashboardSignalSlot, Finding, ItemKind, Profile, QueryStat, Report, Severity, Signal, Tile, TileItem,
    TileKey, TileMetric, TileStatus, app_queries_with_profile, family_in, format, is_off, no_workload, query_handle,
    setting, severity_status, signal_status, signal_value, span, t, window_phrase,
};
use crate::IoAccounting;
use crate::SnapshotDraft as Snapshot;
use crate::analysis::support::check_query_plan;
use crate::{FileIo, FileKind, Replica, ReplicaRole};

#[cfg(test)]
mod io_tests;

/// The worst finding of one dashboard signal slot, for a tile that leads with it.
/// Findings arrive ranked by impact; among equally severe ones the first is the most important. (`max_by_key` keeps
/// the last of equal maximums, hence the reversal.)
pub(crate) fn worst_finding(report: &Report, slot: DashboardSignalSlot) -> Option<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.facts.signal_slot == Some(slot) && f.is_actionable())
        .rev()
        .max_by_key(|f| f.severity)
}

/// A source problem or collector's note, when it explains why a tile has nothing to show.
pub(super) fn collector_note(s: &Snapshot, names: &[&str]) -> Option<String> {
    s.source_problem(names).or_else(|| {
        s.notes
            .iter()
            .find(|n| names.iter().any(|name| crate::same_source(name, &n.collector)))
            .map(|n| n.message.to_string())
    })
}

pub(super) fn file_name(f: &FileIo, profile: &Profile) -> String {
    profile.storage_file_label(f.kind, f.database.as_deref(), &f.name)
}

/// What a file is waited on for: reads of data, writes or flushes of the log.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Waited {
    Read,
    Write,
    Flush,
}

/// Whether the log's writes are flushes (`fsync`) rather than writes: the engine says which it timed.
fn flushes(f: &FileIo) -> bool {
    f.write_operation == Some(crate::signals::FileWriteOperation::Flush)
}

/// The latency a file is waited on for (reads of data, writes of the log) and how many operations it averages.
pub(super) fn waited_latency(f: &FileIo) -> Option<(f64, f64, Waited)> {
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
fn coherent_latency(files: &[FileIo], log: bool) -> Option<(f64, Waited)> {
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
            || !culprit_check_kit::storage::same_storage_population(first, file)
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
    if !operations.is_finite()
        || !milliseconds.is_finite()
        || operations < culprit_check_kit::storage::STORAGE_MIN_OPERATIONS
    {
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

fn storage_item(report: &Report, file: &FileIo, profile: &Profile, ordinal: usize) -> Option<(f64, TileItem)> {
    let (average, _, operation) = waited_latency(file)?;
    let snapshot = &report.snapshot;
    let name = file_name(file, profile);
    let label = if file.scope == Some(crate::FileScope::Server) {
        t!("view.dashboard.storage.whole_server", file = name)
    } else if file.scope == Some(crate::FileScope::Database)
        && file.database.as_deref().is_none_or(|database| database == snapshot.server.database)
    {
        t!("view.dashboard.storage.this_database", file = name)
    } else {
        name
    };
    let reference = file.reference();
    let identity = crate::signals::file_reference_key(&reference).ok();
    let status = identity.as_ref().and_then(|_| {
        report
            .findings
            .iter()
            .filter(|finding| finding.is_actionable() && finding.facts.storage_files.contains(&reference))
            .map(|finding| severity_status(finding.severity))
            .max()
    });
    // Detached observations still have timings. Their row ordinal is only a display key.
    let id = identity.unwrap_or_else(|| format!("file-row-{ordinal}"));
    let mut item = TileItem::new(ItemKind::Signal, id, label);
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
    item.status = Some(status.unwrap_or(TileStatus::Info));
    Some((average, item))
}

/// Storage-operation averages remain separate from the other native I/O accounting visible in each source row.
pub(super) fn storage(report: &Report, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    let family = family_in(&s.server, profile);
    let recorded = s.pressure.as_ref().map_or(&[][..], |pressure| pressure.files.as_slice());
    let files: Vec<&FileIo> = recorded.iter().filter(|file| waited_latency(file).is_some()).collect();
    if files.is_empty() {
        // An engine fact only when the scan proves it; otherwise just what this scan lacks (a login that can't read
        // the views, a source that failed).
        let why = profile.missing_storage_latency_reason(
            is_off(setting(s, "track_io_timing")),
            s.server.has(Capability::PerformanceSchema),
            family,
        );
        let mut t = Tile::new(TileKey::Storage, TileStatus::Unavailable, why);
        t.detail = collector_note(s, &[crate::source_id::FILE_LATENCY, "storage", "files", "signals"]);
        return t;
    }
    let (read, log) = (coherent_latency(recorded, false), coherent_latency(recorded, true));
    let flush = log.is_some_and(|(_, operation)| operation == Waited::Flush);
    let op = if flush { "flush" } else { "write" };
    let (status, takeaway) = match worst_finding(report, DashboardSignalSlot::SlowStorage) {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None => match (
            read.map(|(average, _)| format::storage_latency(average)),
            log.map(|(average, _)| format::storage_latency(average)),
        ) {
            (None, None) => (
                TileStatus::Info,
                if files.iter().any(|file| accounting(file) != IoAccounting::StorageOperation) {
                    t!("view.dashboard.storage.native")
                } else if files.iter().any(|file| {
                    waited_latency(file).is_some_and(|(_, operations, _)| {
                        operations >= culprit_check_kit::storage::STORAGE_MIN_OPERATIONS
                    })
                }) {
                    t!("view.dashboard.storage.mixed")
                } else {
                    t!("view.dashboard.storage.too_little")
                },
            ),
            (Some(read), None) => (TileStatus::Info, t!("view.dashboard.storage.averages_read", read = read)),
            (None, Some(log)) => (TileStatus::Info, t!("view.dashboard.storage.averages_log", op = op, log = log)),
            (Some(read), Some(log)) => {
                (TileStatus::Info, t!("view.dashboard.storage.averages_both", read = read, op = op, log = log))
            }
        },
    };
    let mut t = Tile::new(TileKey::Storage, status, takeaway);
    if let Some((avg, _)) = read {
        t.metrics.push(TileMetric::new(
            "read-ms",
            &t!("view.dashboard.storage.metric.read"),
            Some(avg),
            format::storage_latency(avg),
        ));
    }
    if let Some((avg, _)) = log {
        let label = if flush {
            t!("view.dashboard.storage.metric.log_flush")
        } else {
            t!("view.dashboard.storage.metric.log_write")
        };
        t.metrics.push(TileMetric::new("log-write-ms", &label, Some(avg), format::storage_latency(avg)));
    }
    // The slowest files, each by what it's waited on for.
    let mut rows: Vec<_> = files
        .iter()
        .enumerate()
        .filter_map(|(ordinal, file)| {
            storage_item(report, file, profile, ordinal).map(|(average, item)| (average, *file, item))
        })
        .collect();
    rows.sort_by(|a, b| b.0.total_cmp(&a.0));
    // Every row retains its own native scope, reset and operation accounting.
    t.detail = Some(
        rows.iter()
            .take(4)
            .map(|(_, file, _)| {
                format!("{}: {} {}", file_name(file, profile), file.coverage(&s.server.database), io_context(file))
            })
            .collect::<Vec<_>>()
            .join("; "),
    );
    t.items = rows.into_iter().map(|(_, _, item)| item).take(4).collect();
    t
}

/// A pressure signal as a tile row: its label, value and grade.
pub(super) fn signal_item(sig: &Signal) -> TileItem {
    let mut item = TileItem::new(ItemKind::Signal, sig.key.clone(), sig.label.clone());
    item.value = Some(signal_value(sig));
    item.status = Some(signal_status(sig.status));
    item
}

/// New connections per second and connections in use: an application that connects for every request pays for it
/// on every request.
pub(super) fn connections(report: &Report, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    let p = s.pressure.as_ref();
    let rate = p.and_then(|p| p.signal(&culprit_model::MetricKey::from_static(crate::signal_id::NEW_CONNECTIONS)));
    let used = p.and_then(|p| p.signal(&culprit_model::MetricKey::from_static(crate::signal_id::CONNECTIONS)));
    if rate.is_none() && used.is_none() {
        let why = profile.missing_connection_signal_reason(&s.server.version);
        let mut t = Tile::new(TileKey::Connections, TileStatus::Unavailable, why);
        t.detail =
            collector_note(s, &[crate::source_id::CONNECTIONS, crate::source_id::LOGINS, crate::source_id::SESSIONS]);
        return t;
    }
    let (status, takeaway) = match worst_finding(report, DashboardSignalSlot::ConnectionChurn) {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None => match rate {
            Some(r) if r.value >= 1.0 => {
                (TileStatus::Info, t!("view.dashboard.connections.per_second", count = format::count(r.value)))
            }
            Some(r) => (
                TileStatus::Info,
                t!("view.dashboard.connections.per_minute", count = format::count((r.value * 60.0).round())),
            ),
            None => (TileStatus::Info, t!("view.dashboard.connections.no_rate")),
        },
    };
    let mut t = Tile::new(TileKey::Connections, status, takeaway);
    // Under one a second, a per-minute count reads better than "0.0".
    if let Some(r) = rate {
        t.metrics.push(if r.value >= 1.0 {
            TileMetric::new(
                "per-second",
                &t!("view.dashboard.connections.metric.per_second"),
                Some(r.value),
                format::count(r.value),
            )
        } else {
            let per_minute = (r.value * 60.0).round();
            TileMetric::new(
                "per-minute",
                &t!("view.dashboard.connections.metric.per_minute"),
                Some(per_minute),
                format::count(per_minute),
            )
        });
    }
    if let Some(u) = used {
        let item = signal_item(u);
        // Running out of connections is worse than opening too many.
        if let Some(st @ (TileStatus::Bad | TileStatus::Watch)) = item.status {
            t.status = t.status.max(st);
        }
        t.items.push(item);
    }
    for key in [
        crate::signal_id::SESSION_LENGTH,
        crate::signal_id::POOLED_REUSE,
        crate::signal_id::THREAD_CACHE_MISSES,
        crate::signal_id::SESSIONS_ABANDONED,
    ] {
        if let Some(sig) = p.and_then(|p| p.signal(&culprit_model::MetricKey::from_static(key))) {
            t.items.push(signal_item(sig));
        }
    }
    t.items.truncate(4);
    t
}

pub(super) fn lag_text(r: &Replica) -> String {
    r.lag_seconds
        .map(|sec| t!("view.dashboard.replication.behind", duration = format::duration(sec * 1000.0)))
        .or_else(|| r.lag_bytes.map(|b| t!("view.dashboard.replication.log", size = format::bytes(b))))
        .or_else(|| r.state_words())
        .unwrap_or_else(|| t!("view.dashboard.replication.in_sync"))
}

/// How far replicas and replication slots are behind, worst first.
pub(super) fn replication(report: &Report, empty_status: TileStatus, empty_message: &str, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    let family = family_in(&s.server, profile);
    let replicas = s.pressure.as_ref().map(|p| p.replicas.as_slice()).unwrap_or_default();
    if replicas.is_empty() {
        if let Some(note) = collector_note(s, &[crate::source_id::REPLICATION]) {
            let mut t = Tile::new(
                TileKey::Replication,
                TileStatus::Unavailable,
                t!("view.dashboard.replication.unreadable", family = family),
            );
            t.detail = Some(note);
            return t;
        }
        return Tile::new(
            TileKey::Replication,
            empty_status,
            crate::i18n::t(empty_message, &[("family", family.into())]),
        );
    }
    let (status, takeaway) = match worst_finding(report, DashboardSignalSlot::ReplicaLag) {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None => (
            TileStatus::Info,
            t!("view.dashboard.replication.recorded", n = replicas.len(), count = replicas.len().to_string()),
        ),
    };
    let mut t = Tile::new(TileKey::Replication, status, takeaway);
    let mut rows: Vec<&Replica> = replicas.iter().collect();
    rows.sort_by(|a, b| {
        b.lag_seconds
            .unwrap_or(0.0)
            .total_cmp(&a.lag_seconds.unwrap_or(0.0))
            .then(b.lag_bytes.unwrap_or(0.0).total_cmp(&a.lag_bytes.unwrap_or(0.0)))
    });
    t.items = rows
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
            item.status = Some(
                report
                    .findings
                    .iter()
                    .filter(|f| {
                        f.facts.signal_slot == Some(DashboardSignalSlot::ReplicaLag)
                            && f.is_actionable()
                            && f.subject.name == r.name
                    })
                    .map(|f| severity_status(f.severity))
                    .max()
                    .unwrap_or(TileStatus::Info),
            );
            item
        })
        .collect();
    t
}

/// Statements whose runs fail or are cancelled (timeouts), from the counts the engine keeps per statement.
pub(super) fn failures(report: &Report, profile: &Profile) -> Tile {
    let s = &report.snapshot;
    if let Some(history) = s.termination_history() {
        use culprit_yugabyte_knowledge::dashboard::{Terminations, visible_terminations};
        let count = history.events.len();
        let view = Terminations {
            source: &history.source,
            start: &history.requested_start,
            end: &history.requested_end,
            visibility: &history.visibility,
            partial: history.partial,
        }
        .summary(count);
        let mut tile = Tile::new(TileKey::Failures, TileStatus::Info, view.headline);
        tile.title = view.title;
        tile.detail = Some(view.detail);
        tile.metrics.push(TileMetric::new("records", &view.counter_label, Some(count as f64), count.to_string()));
        tile.items = visible_terminations(&history.events)
            .enumerate()
            .map(|(i, event)| {
                let mut item = TileItem::new(ItemKind::Signal, i.to_string(), event.reason.label());
                item.value = Some(event.ended_at.clone());
                item
            })
            .collect();
        return tile;
    }
    if let Some(reason) = s.source_problem(&[crate::source_id::DOCDB_TERMINATIONS]) {
        let mut tile = Tile::new(
            TileKey::Failures,
            TileStatus::Unavailable,
            t!("view.dashboard.failures.terminations_unavailable"),
        );
        tile.detail = Some(reason);
        return tile;
    }
    if !(s.log_failures().next().is_none()) {
        let total: f64 = s.log_failures().map(|f| f.count).sum();
        let found: Vec<_> =
            report.findings.iter().filter(|f| f.facts.signal_slot == Some(DashboardSignalSlot::LoggedErrors)).collect();
        let worst = found.iter().filter(|f| f.is_actionable()).max_by_key(|f| f.severity);
        let mut tile = Tile::new(
            TileKey::Failures,
            worst.map_or(TileStatus::Info, |f| severity_status(f.severity)),
            worst.map_or_else(
                || t!("view.dashboard.failures.log_errors", count = format::count(total)),
                |f| f.title.clone(),
            ),
        );
        tile.detail = Some(t!("view.dashboard.failures.log_detail"));
        tile.metrics.push(TileMetric::new(
            "records",
            &t!("view.dashboard.failures.metric.log_records"),
            Some(total),
            format::count(total),
        ));
        tile.items = found
            .iter()
            .take(4)
            .map(|f| {
                let mut item = TileItem::new(ItemKind::Finding, f.id.clone(), f.title.clone());
                item.finding_id = Some(f.id.to_string());
                item.status = Some(if f.is_actionable() { severity_status(f.severity) } else { TileStatus::Info });
                item
            })
            .collect();
        return tile;
    }
    let family = family_in(&s.server, profile);
    let Some(w) = &s.workload else {
        return no_workload(TileKey::Failures, t!("view.dashboard.no_workload.failures"));
    };
    let counted: Vec<(&QueryStat, f64)> =
        app_queries_with_profile(s, profile).filter_map(|q| q.costs.as_ref()?.unfinished().map(|u| (q, u))).collect();
    if counted.is_empty() {
        let why = profile.missing_unfinished_runs_reason(
            w.kind() == Some(crate::WorkloadKind::SlowLog),
            w.log.as_deref(),
            family,
        );
        return Tile::new(TileKey::Failures, TileStatus::Unavailable, why);
    }
    let mut failing: Vec<(&QueryStat, f64, f64)> = counted
        .into_iter()
        .filter(|(_, u)| *u > 0.0)
        .map(|(q, u)| (q, u, if q.executions > 0.0 { (u / q.executions).min(1.0) } else { 1.0 }))
        .collect();
    failing.sort_by(|a, b| b.1.total_cmp(&a.1));
    let total: f64 = failing.iter().map(|f| f.1).sum();
    let window = window_phrase(w);
    let (status, takeaway) = match worst_finding(report, DashboardSignalSlot::FailingQuery) {
        Some(f) => (severity_status(f.severity), format!("{}.", f.title.trim_end_matches('.'))),
        None if failing.is_empty() => (TileStatus::Good, t!("view.dashboard.failures.none", window = &window)),
        None => {
            let runs = total.round() as usize;
            (
                TileStatus::Info,
                t!("view.dashboard.failures.unfinished", n = runs, count = runs.to_string(), window = &window),
            )
        }
    };
    let mut t = Tile::new(TileKey::Failures, status, takeaway);
    t.metrics.push(TileMetric::new(
        "statements",
        &t!("view.dashboard.failures.metric.statements"),
        Some(failing.len() as f64),
        failing.len().to_string(),
    ));
    t.metrics.push(TileMetric::new(
        "runs",
        &t!("view.dashboard.failures.metric.unfinished"),
        Some(total),
        format::count(total),
    ));
    t.items = failing
        .iter()
        .take(4)
        .map(|(q, unfinished, rate)| {
            let mut item = TileItem::new(ItemKind::Query, q.id.clone(), query_handle(q));
            item.query_id = Some(q.id.clone());
            // Fewer than five unfinished runs is too few to grade (a grey dot), so the value says how few.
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
            let finding = report.findings.iter().find(|f| {
                f.facts.signal_slot == Some(DashboardSignalSlot::FailingQuery) && f.queries.iter().any(|r| r.id == q.id)
            });
            item.finding_id = finding.map(|f| f.id.to_string());
            item.status = Some(
                finding.filter(|f| f.is_actionable()).map(|f| severity_status(f.severity)).unwrap_or(TileStatus::Info),
            );
            item
        })
        .collect();
    t
}

pub(super) fn statistics(report: &Report, profile: &Profile, plans: Option<crate::CheckPlans<'_>>) -> Tile {
    let s = &report.snapshot;
    let locked = report.locked.len();
    let stats_findings: Vec<&Finding> =
        report.findings.iter().filter(|f| f.facts.cause == Some(crate::FindingCause::StatisticsCapture)).collect();
    let mut tile = match &s.workload {
        None => {
            let missing = s.server.missing.iter().find(|m| m.capability.is_workload_source());
            // Red when a source of query history is missing and can be turned on; an engine that keeps none (SQLite,
            // whose statements can come from the application's log) isn't failing at anything.
            let turn_on = missing.filter(|m| m.capability != Capability::QueryLog);
            let mut t = Tile::new(
                TileKey::Statistics,
                if turn_on.is_some() { TileStatus::Bad } else { TileStatus::Unavailable },
                match missing {
                    Some(m) => t!("view.dashboard.statistics.no_history_because", reason = m.reason.clone()),
                    None => t!("view.dashboard.statistics.no_history", family = family_in(&s.server, profile)),
                },
            );
            t.detail = Some(if turn_on.is_some() {
                t!("view.dashboard.statistics.turn_on_detail")
            } else {
                t!("view.dashboard.statistics.no_history_detail")
            });
            t.fix_sql = turn_on.and_then(|m| m.action.as_ref()).map(|action| action.sql.clone());
            t.items = s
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
            let planned = app_queries_with_profile(s, profile).filter(|q| check_query_plan(q, plans).is_some()).count();
            let window = window_phrase(w);
            let mut status = TileStatus::Good;
            let (n, count, with_plans) =
                (w.query_count as usize, (w.query_count as usize).to_string(), planned.to_string());
            let mut takeaway = if w.log.is_some() {
                // The phrase already names the log: "the 48 minutes the Rails log covers".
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
            if let (Some(used), Some(max)) = (
                setting(s, "query_store_options.current_storage_size_mb").and_then(|v| v.parse::<f64>().ok()),
                setting(s, "query_store_options.max_storage_size_mb").and_then(|v| v.parse::<f64>().ok()),
            ) && max > 0.0
                && used / max >= 0.9
                // With size-based cleanup on AUTO it trims its oldest data at 90% and never fills: that's how it runs.
                && !setting(s, "query_store_options.size_based_cleanup_mode_desc")
                    .is_some_and(|v| v.eq_ignore_ascii_case("AUTO"))
            {
                status = TileStatus::Watch;
                takeaway = t!("view.dashboard.statistics.query_store_full", share = format::percent(used / max));
            }
            // A log without timestamps covers a period nobody can say: not "thin", unknown.
            let short = if w.log.is_some() { !w.window_unknown() } else { !w.is_windowed() };
            if short && w.measurement_hours().is_some_and(|hours| hours < 1.0) {
                status = status.max(TileStatus::Watch);
                takeaway = if w.log.is_some() {
                    t!("view.dashboard.statistics.thin_log", window = &window)
                } else {
                    t!("view.dashboard.statistics.thin", source = w.source_name(), window = &window)
                };
            }
            if let Some(worst) = stats_findings.iter().rev().max_by_key(|f| f.severity) {
                status =
                    status.max(if worst.severity >= Severity::Medium { TileStatus::Watch } else { TileStatus::Info });
                if status >= TileStatus::Watch && worst.severity >= Severity::Medium {
                    takeaway = format!("{}.", worst.title.trim_end_matches('.'));
                }
            }
            let mut t = Tile::new(TileKey::Statistics, status, takeaway);
            // The slow query log only has statements over long_query_time: say so where its numbers are summarized.
            if w.kind() == Some(crate::WorkloadKind::SlowLog) {
                t.detail = collector_note(s, &[crate::source_id::WORKLOAD]);
            }
            t.metrics = vec![
                TileMetric::new(
                    "queries",
                    &t!("view.dashboard.metric.queries"),
                    Some(w.query_count),
                    format::count(w.query_count),
                ),
                TileMetric::new("plans", &t!("view.dashboard.metric.with_plans"), Some(planned as f64), with_plans),
                TileMetric::new(
                    "window-hours",
                    &t!("view.dashboard.metric.covers"),
                    w.measurement_hours(),
                    span(w.measurement_hours().unwrap_or_default()),
                ),
            ];
            t.items = stats_findings
                .iter()
                .map(|f| {
                    let mut item = TileItem::new(ItemKind::Finding, f.id.clone(), f.title.clone());
                    item.status = Some(severity_status(f.severity));
                    item.finding_id = Some(f.id.to_string());
                    item
                })
                .collect();
            t.fix_sql = stats_findings.first().and_then(|f| f.fix.as_ref()).and_then(|f| f.sql.clone());
            t
        }
    };
    tile.metrics.push(TileMetric::new(
        "locked",
        &t!("view.dashboard.statistics.metric.locked"),
        Some(locked as f64),
        locked.to_string(),
    ));
    if locked > 0 && tile.detail.is_none() {
        let needs: Vec<String> = {
            let mut caps: Vec<String> = report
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
            checks = format::list(&report.locked.iter().map(|l| l.check.title.clone()).take(3).collect::<Vec<_>>()),
            capabilities = format::list(&needs)
        ));
    }
    tile
}
