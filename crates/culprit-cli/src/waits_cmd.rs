//! `culprit waits`: where database time goes, by wait category with the queries behind each, plus the server's pressure
//! signals; `--now` samples what it waits on right now.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use clap::Args;
use culprit_core::Pressure;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{
    error::{Error, Result},
    format,
    resources::{Replica, ReplicaRole, Signal, SignalStatus, SignalUnit},
    t,
    waits::{SignalScope, WaitsReport},
};
use culprit_workspace::presentation::records;
use culprit_workspace::presentation::waits::overview::RetainedOverview;
use culprit_workspace::{Workspace, presentation::waits::wire};

use crate::output::{Format, Out};
use crate::report_target::ReportTarget;

#[derive(Args)]
pub struct WaitsArgs {
    /// A saved connection name.
    pub connection: Option<String>,
    /// Sample what the server waits on right now instead of reading the latest scan.
    #[arg(long, conflicts_with_all = ["window", "window_days"])]
    pub now: bool,
    /// Length of the --now sample in seconds (1 to 60, 30 without it).
    #[arg(long, requires = "now")]
    pub seconds: Option<u32>,
    /// Read the latest scan with this window (SQL Server Query Store days).
    #[arg(long, value_parser = crate::parse_window_days_arg)]
    pub window_days: Option<u32>,
    /// Read the latest scan with this window, in days, hours or minutes: 6h, 90m, 2d. Instead of --window-days.
    #[arg(long, value_parser = crate::parse_window_arg, conflicts_with = "window_days", value_name = "DURATION")]
    pub window: Option<u32>,
    /// Explain a saved snapshot or report file instead of a connection's latest scan.
    #[arg(long, conflicts_with = "now")]
    pub file: Option<PathBuf>,
}

pub fn run<'a>(ws: &'a Workspace, args: WaitsArgs, out: &'a Out) -> crate::CommandTask<'a> {
    if args.now { Box::pin(sample_now(ws, args, out)) } else { Box::pin(async move { read_report(ws, &args, out) }) }
}

async fn sample_now(ws: &Workspace, args: WaitsArgs, out: &Out) -> Result<u8> {
    let connection = args.connection.ok_or_else(|| Error::invalid(t!("cli.waits.name_one")))?;
    let seconds = culprit_workspace::window::WaitSampleDuration::local(args.seconds.unwrap_or(30))?.seconds();
    if out.format() == Format::Text {
        out.note(&t!("cli.waits.sampling", connection = &connection, seconds = seconds.to_string()));
    }
    let sample = ws.execution().wait_sample(&ws.connections().select(&connection)?, seconds).await?;
    let engine = ws.roster().require(&sample.engine)?;
    let publication = wire::LiveSample::new(&sample, engine)?;
    match out.format() {
        Format::Json => out.value(&records::wait_sample(&publication.shared())?),
        format => out.document(|writer| write_body(writer, format, &sample_text(&connection, &publication.shared()))),
    }
    Ok(0)
}

fn read_report(ws: &Workspace, args: &WaitsArgs, out: &Out) -> Result<u8> {
    match (&args.file, &args.connection) {
        (Some(path), _) => from_file(ws, path, out),
        (None, Some(connection)) => {
            from_connection(ws, connection, crate::resolve_window_minutes(args.window, args.window_days)?, out)
        }
        (None, None) => Err(Error::invalid(t!("cli.waits.name_or_file"))),
    }
}

fn from_file(ws: &Workspace, path: &Path, out: &Out) -> Result<u8> {
    let report = ws.reports().analyze_file(path)?;
    print_snapshot(ReportTarget::File(path), &culprit_workspace::resolve_report(&report, ws.roster())?, out)?;
    Ok(0)
}

fn from_connection(ws: &Workspace, connection: &str, window: Option<u32>, out: &Out) -> Result<u8> {
    let report =
        ws.reports().latest(connection, culprit_workspace::ReportOptions::window(window))?.ok_or_else(|| {
            Error::not_found(t!("engine.reporting.no_report_yet", name = connection))
                .with_hint(t!("engine.reporting.no_report_yet_hint"))
        })?;
    print_snapshot(ReportTarget::Saved(connection), &culprit_workspace::resolve_report(&report, ws.roster())?, out)?;
    Ok(0)
}

fn print_snapshot(target: ReportTarget<'_>, admitted: &culprit_core::ResolvedReport<'_>, out: &Out) -> Result<()> {
    const TEXT_WIDTH: usize = 70;
    let original = admitted.snapshot();
    let name = match target {
        ReportTarget::Saved(name) => name,
        ReportTarget::File(_) => &original.wire().connection,
    };
    let taken_at = original.wire().taken_at.as_str();
    let policy = SqlDisclosure::redacted(original.engine());
    wire::with_retained(admitted, policy, |view| {
        let waits = view.rows(TEXT_WIDTH);
        let pressure = view.pressure();
        let overview = view.overview();
        let sections = view.sections()?;
        match out.format() {
            Format::Json => out.value(&view.record(false)?),
            format => out.document(|writer| {
                write_body(writer, format, &report_text(name, taken_at, target, pressure, waits.as_ref(), overview))?;
                for section in sections.iter() {
                    if format == Format::Md {
                        writeln!(writer, "\n{}", section.markdown())?;
                    } else {
                        writeln!(writer, "\n{}", section.text())?;
                    }
                }
                Ok(())
            }),
        }
        Ok(())
    })
}

fn write_body(writer: &mut dyn std::io::Write, format: Format, body: &str) -> std::io::Result<()> {
    if format == Format::Md {
        write!(writer, "{}", culprit_model::presentation::section::markdown_text_block(body))
    } else {
        write!(writer, "{body}")
    }
}

fn bar(share: f64) -> String {
    let filled = (share.clamp(0.0, 1.0) * 20.0).round() as usize;
    format!("{}{}", "█".repeat(filled), "·".repeat(20 - filled))
}

fn report_text(
    name: &str,
    taken_at: &str,
    target: ReportTarget<'_>,
    pressure: Option<&Pressure>,
    waits: Option<&WaitsReport>,
    overview: &RetainedOverview<'_>,
) -> String {
    let mut body = String::new();
    match waits {
        Some(w) => {
            let title = if w.activity.is_some() {
                t!("cli.waits.activity_title", name = name)
            } else {
                t!("cli.waits.title", name = name)
            };
            let _ = writeln!(body, "{title} · {}", w.source);
            body.push('\n');
            if let Some(activity) = &w.activity {
                let observations = t!(
                    "cli.waits.observations",
                    retained_n = activity.period.observations,
                    retained = format::count(activity.period.observations),
                    weighted_n = activity.period.weighted_observations,
                    weighted = format::count(activity.period.weighted_observations)
                );
                let partial = if activity.period.partial { t!("cli.waits.partial") } else { String::new() };
                let _ = writeln!(body, "{observations} {partial}");
                for c in &activity.categories {
                    let _ = writeln!(
                        body,
                        "{:>5}  {}  {:<22} {}",
                        format::percent(c.share),
                        bar(c.share),
                        c.label,
                        t!("cli.waits.weight", weight = format::count(c.weighted_observations))
                    );
                    for e in c.events.iter().take(5) {
                        let node = e.node.clone().unwrap_or_else(|| t!("cli.unknown"));
                        let _ = writeln!(
                            body,
                            "{:>29}{} · {} · {}{} · {}",
                            "",
                            e.component,
                            e.wait_event,
                            t!("cli.waits.node", node = node),
                            e.query_id
                                .as_ref()
                                .map(|id| format!(" · {}", t!("cli.waits.query", id = id)))
                                .unwrap_or_default(),
                            t!("cli.waits.weight", weight = format::count(e.weighted_observations))
                        );
                    }
                    for q in c.queries.iter().take(3) {
                        let share =
                            t!("cli.waits.share_of_weight", share = format::percent(q.share_of_category), id = &q.id);
                        let _ = writeln!(body, "{:>29}{share} {}", "", q.text.as_deref().unwrap_or_default());
                    }
                }
            }
            for c in &w.categories {
                let _ = writeln!(
                    body,
                    "{:>5}  {}  {:<22} {:>9}   {}",
                    format::percent(c.share),
                    bar(c.share),
                    c.label,
                    format::duration(c.wait_ms),
                    c.top_wait.as_deref().unwrap_or("")
                );
                if let Some(detail) = &c.detail {
                    let _ = writeln!(body, "{:>29}{detail}", "");
                }
                for q in c.queries.iter().take(3) {
                    let recorded = t!("cli.waits.recorded", time = format::duration(q.wait_ms));
                    let query = t!("cli.waits.query", id = format!("{:<8}", q.id));
                    let _ = writeln!(body, "{:>29}{recorded}  {query} {}", "", q.text);
                }
            }
            for note in &w.notes {
                body.push('\n');
                let _ = writeln!(body, "{}", t!("cli.note", note = note));
            }
        }
        None => {
            let _ = writeln!(body, "{}", t!("cli.waits.none", name = name));
            if let Some(reason) = overview.activity_unavailable() {
                let _ = writeln!(body, "{}", t!("cli.waits.activity_unavailable", reason = reason));
            }
            if let Some(alias) = target.saved_word() {
                let command = format!("culprit waits {alias} --now");
                let _ = writeln!(body, "{}", t!("cli.waits.sample_now", command = command));
            }
        }
    }
    if let Some(reason) = overview.sessions_unavailable() {
        let _ = writeln!(body, "\n{}", t!("cli.note", note = reason));
    }
    body.push_str(overview.endings_text());
    if let Some(p) = pressure {
        let one_period = !p.signals.iter().any(|signal| signal.scope == SignalScope::Cumulative);
        let hours = p.counted_from().filter(|_| one_period).and_then(|from| from.hours_until(taken_at));
        write_signals(&mut body, &t!("cli.waits.health"), hours, &p.signals);
        write_storage(&mut body, p);
        write_replicas(&mut body, &p.replicas);
    }
    body.push_str(&overview.operations_text());
    body
}

fn sample_text(name: &str, s: &wire::PublishedSample) -> String {
    let mut body = String::new();
    let title = t!("cli.waits.now_title", name = name, seconds = s.seconds.round().to_string());
    let _ = writeln!(body, "{title} · {}", s.method);
    body.push('\n');
    if s.categories.is_empty() {
        let _ = writeln!(body, "{}", t!("cli.waits.nothing_waited"));
    }
    for category in &s.categories {
        let _ = writeln!(
            body,
            "{:>5}  {:<20}  {:<22} {:>9}   {}",
            category.share.map(format::percent).unwrap_or_else(|| t!("cli.unknown")),
            category.share.map(bar).unwrap_or_default(),
            category.label,
            category.wait_ms.map(format::duration).unwrap_or_else(|| t!("cli.unknown")),
            category.top_wait.as_deref().unwrap_or_default()
        );
    }
    if let Some(a) = s.active_sessions {
        body.push('\n');
        let _ = writeln!(body, "{}", t!("cli.waits.busy_sessions", count = format::count(a)));
    }
    if !s.signals.is_empty() {
        write_signals(&mut body, &t!("cli.waits.during_sample"), None, &s.signals);
    }
    for note in &s.notes {
        let _ = writeln!(body, "{}", t!("cli.note", note = note));
    }
    body
}

/// `hours_up` is how long the totals since the server's start count.
fn write_signals(body: &mut String, title: &str, hours_up: Option<f64>, signals: &[Signal]) {
    if signals.is_empty() {
        return;
    }
    body.push('\n');
    let _ = match hours_up {
        Some(h) => {
            writeln!(body, "{}", t!("cli.waits.signals_since", title = title, span = format::duration(h * 3_600_000.0)))
        }
        None => writeln!(body, "{title}"),
    };
    for s in signals {
        let mark = match s.status {
            SignalStatus::Bad => "●",
            SignalStatus::Watch => "◐",
            SignalStatus::Good => "○",
            SignalStatus::Info => " ",
        };
        let scope = match s.scope {
            SignalScope::Now => t!("cli.waits.signal_scope.now"),
            SignalScope::SinceStartup => t!("cli.waits.signal_scope.since_start"),
            SignalScope::Cumulative => t!("common.signal_scope.cumulative"),
            SignalScope::Sampled => t!("cli.waits.signal_scope.sampled"),
            SignalScope::LastHour => t!("cli.waits.signal_scope.last_hour"),
            SignalScope::QueryHistory => t!("cli.waits.signal_scope.query_history"),
            SignalScope::Window => t!("cli.waits.signal_scope.window"),
        };
        let line =
            format!("  {mark} {:<36} {:>10}  {:<11} {}", s.label, value(s), scope, s.healthy.as_deref().unwrap_or(""));
        let _ = writeln!(body, "{}", line.trim_end());
    }
}

pub fn value(s: &Signal) -> String {
    match s.unit {
        SignalUnit::Percent => format::percent_value(s.value),
        // Under one every ten seconds, a per-minute rate says more than "0.0/s".
        SignalUnit::PerSecond if s.value > 0.0 && s.value < 0.1 => {
            t!("cli.unit.per_minute", n = format::count(s.value * 60.0))
        }
        SignalUnit::PerSecond => t!("cli.unit.per_second", n = format::count(s.value)),
        SignalUnit::PerHour => t!("cli.unit.per_hour", n = format::count(s.value)),
        SignalUnit::Count => format::count(s.value),
        SignalUnit::Bytes => format::bytes(s.value),
        SignalUnit::Milliseconds => format::duration(s.value),
        SignalUnit::Seconds => format::duration(s.value * 1000.0),
    }
}

/// Latency per file, slowest first: what reads and writes took on average since startup.
fn write_storage(body: &mut String, pressure: &Pressure) {
    const SHOWN: usize = 12;
    let files = &pressure.files;
    if files.is_empty() {
        return;
    }
    body.push('\n');
    let _ = writeln!(body, "{}", t!("cli.waits.storage"));
    let avg = |valid: bool, ms: Option<f64>, n: f64| match ms {
        Some(ms) if valid && n.is_finite() && n > 0.0 && ms.is_finite() && ms >= 0.0 => {
            format!("{:>9} × {:<6}", format::storage_latency(ms / n), format::count(n))
        }
        _ if n.is_finite() && n > 0.0 => format!("{:>9} × {:<6}", t!("cli.waits.untimed"), format::count(n)),
        _ => format!("{:>18}", ""),
    };
    for f in files.iter().take(SHOWN) {
        let valid = f.context.is_valid();
        let name = match &f.database {
            Some(db) if !f.name.starts_with(db.as_str()) => format!("{db} · {}", f.name),
            _ => f.name.clone(),
        };
        let _ = writeln!(
            body,
            "  {:<34} {}  {}",
            short(&name, 34),
            t!("cli.waits.reads", reads = avg(valid, f.read_ms, f.reads)),
            t!("cli.waits.writes", writes = avg(valid, f.write_ms, f.writes))
        );
    }
    let more = pressure.file_count().saturating_sub(SHOWN);
    if more > 0 {
        let _ = writeln!(body, "  {}", t!("cli.waits.more_files", n = more, count = format::count(more as f64)));
    }
}

fn write_replicas(body: &mut String, replicas: &[Replica]) {
    if replicas.is_empty() {
        return;
    }
    body.push('\n');
    let _ = writeln!(body, "{}", t!("cli.waits.replication"));
    for r in replicas {
        let role = match r.role {
            ReplicaRole::Replica => t!("cli.waits.role.replica"),
            ReplicaRole::ThisServer => t!("cli.waits.role.this_server"),
            ReplicaRole::Slot => t!("cli.waits.role.slot"),
        };
        let mut parts: Vec<String> = Vec::new();
        parts.extend(r.state_words());
        parts.extend(r.sync.clone());
        if let Some(s) = r.lag_seconds {
            parts.push(t!("cli.waits.behind", duration = format::duration(s * 1000.0)));
        }
        if let Some(b) = r.lag_bytes {
            parts.push(if r.role == ReplicaRole::Slot {
                t!("cli.waits.kept", size = format::bytes(b))
            } else {
                t!("cli.waits.not_applied", size = format::bytes(b))
            });
        }
        parts.extend(r.error.clone());
        let _ = writeln!(body, "  {:<11} {:<28} {}", role, short(&r.name, 28), parts.join(" · "));
    }
}

fn short(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    format!("{}…", text.chars().take(max - 1).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileIoContext},
    };

    #[test]
    fn storage_says_how_many_files_it_does_not_show() {
        let file = |at: usize| FileIo {
            name: format!("data-{at}"),
            kind: FileKind::Data,
            context: FileIoContext::STORAGE,
            database: None,
            reads: 1.0,
            read_ms: Some(1.0),
            queued_read_ms: None,
            read_bytes: None,
            writes: 0.0,
            write_ms: None,
            queued_write_ms: None,
            write_bytes: None,
            logical_size: None,
            maximum_size: None,
            scope: None,
            stats_reset: None,
            write_operation: None,
        };
        let written = |count: usize| {
            let mut pressure = Pressure::default();
            pressure.keep_files((0..count).map(file).collect());
            let mut body = String::new();
            write_storage(&mut body, &pressure);
            (body.matches("data-").count(), body.lines().last().unwrap().trim().to_owned())
        };
        let more = |n: usize| t!("cli.waits.more_files", n = n, count = n.to_string());
        assert!(written(12).1.starts_with("data-"));
        assert_eq!(written(13), (12, more(1)));
        assert_eq!(written(40), (12, more(28)));
    }
}
