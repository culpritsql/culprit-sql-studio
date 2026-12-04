//! `culprit dashboard`: one database at a glance. Each tile is one plain sentence, the numbers behind it, the rows to
//! open and the command to run next, the same as the app's dashboard.

use clap::Args;
use culprit_core::{Dashboard, Result, SnapshotOptions, Tile, TileKey, TileStatus};
use culprit_workspace::Workspace;
use serde_json::json;

use crate::{
    ReportSource,
    output::{Format, Out, age},
    select_report_source,
};

#[derive(Args)]
pub struct DashboardArgs {
    /// A saved connection name, or a saved report file.
    pub connection: String,
    /// Read the latest scan with this window (SQL Server Query Store days).
    #[arg(long)]
    pub window_days: Option<u32>,
    /// Read the latest scan with this window, in days, hours or minutes: 6h, 90m, 2d. Instead of --window-days.
    #[arg(long, value_parser = crate::parse_window_arg, conflicts_with = "window_days", value_name = "DURATION")]
    pub window: Option<u32>,
    /// Take a fresh scan first instead of reading the latest one.
    #[arg(long)]
    pub scan: bool,
    /// Don't read sessions; the "right now" tile then says it wasn't read.
    #[arg(long)]
    pub no_live: bool,
}

pub fn run<'a>(ws: &'a Workspace, args: DashboardArgs, out: &'a Out) -> crate::CommandTask<'a> {
    Box::pin(async move {
        let dashboard = match select_report_source(ws, &args.connection, None)? {
            ReportSource::File(path) => from_file(ws, path)?,
            ReportSource::Alias if !args.scan => {
                ws.dashboard(&args.connection, crate::window_minutes(args.window, args.window_days), !args.no_live)
                    .await?
            }
            ReportSource::Alias => {
                from_connection(ws, &args, out, &mut ws.require_local_saved_report(&args.connection)?).await?
            }
            ReportSource::Saved(mut source) => from_connection(ws, &args, out, &mut source).await?,
        };
        print_dashboard(dashboard, out, ws.roster())?;
        Ok(0)
    })
}

fn from_file(ws: &Workspace, path: &std::path::Path) -> Result<Dashboard> {
    let report = ws.analyze_file(path)?;
    culprit_workspace::dashboard_report_in(&culprit_workspace::resolve_report(&report, ws.roster())?)
}

async fn from_connection(
    ws: &Workspace,
    args: &DashboardArgs,
    out: &Out,
    source: &mut culprit_workspace::LocalSavedReport<'_>,
) -> Result<Dashboard> {
    let window = crate::window_minutes(args.window, args.window_days);
    if args.scan {
        source.require_current()?;
        let defaults = SnapshotOptions::default();
        let options = defaults.clone().with_window_minutes(window.unwrap_or(defaults.window_in_minutes()));
        out.progress(&culprit_core::t!("cli.scanning", connection = &args.connection));
        let observation = ws.begin_provider_read(culprit_core::ProviderReadKind::Scan)?;
        #[cfg(test)]
        BEFORE_SCAN.with(|hook| {
            if let Some(change) = hook.take() {
                change();
            }
        });
        let result = source.scan(&options, observation.operation()?).await;
        // A replaced route cannot publish even the progress receipt of its original operation.
        source.require_current()?;
        let attempt = observation.finish_call(result);
        let current = attempt.acquisition().map(culprit_workspace::explain_provider_acquisition);
        match attempt.into_result() {
            Ok(_) => {
                if let Some(current) = &current {
                    out.current_acquisition(current);
                }
            }
            Err(error) => {
                if let Some(current) = &current {
                    out.acquisition_failure(current, &error);
                }
                return Err(error);
            }
        }
    }
    source.dashboard(window, !args.no_live).await
}

#[cfg(test)]
thread_local! {
    static BEFORE_SCAN: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

fn print_dashboard(mut dashboard: Dashboard, out: &Out, roster: &culprit_core::Roster) -> Result<()> {
    let connection = dashboard.connection.clone();
    let engine = roster.require(&dashboard.engine)?;
    for tile in &mut dashboard.tiles {
        tile.next = next(tile, &connection, engine.spec());
    }
    match out.format() {
        Format::Json | Format::Sarif => out.value(&json!(dashboard)),
        Format::Md => print_markdown(&dashboard),
        Format::Text => print_text(&dashboard, out),
    }
    Ok(())
}

/// The command that shows more of what a tile is about; none where the engine has nothing more to say (SQLite has no
/// server to ask about sessions, waits or deadlocks, and no history to compare periods of).
fn next(tile: &Tile, connection: &str, profile: &culprit_core::Profile) -> Option<String> {
    let abilities = profile.abilities();
    if tile.key == TileKey::Deadlocks && !abilities.deadlocks {
        return None;
    }
    let c = shell_word(connection);
    if !abilities.sessions {
        return match tile.key {
            TileKey::Findings | TileKey::Failures => Some(format!("culprit findings {c}")),
            TileKey::TopQueries => Some(format!("culprit top {c}")),
            TileKey::Indexes => Some(format!("culprit indexes {c}")),
            TileKey::Plans => {
                let id = tile.items.first().and_then(|i| i.query_id.as_deref())?;
                Some(format!("culprit explain {c} --query-id {}", shell_word(id)))
            }
            TileKey::Statistics if tile.status == TileStatus::Unavailable => {
                Some(format!("culprit conn set {c} --query-log <file>"))
            }
            _ => None,
        };
    }
    Some(match tile.key {
        TileKey::DbTime => format!("culprit changes {c}"),
        TileKey::Findings => format!("culprit findings {c}"),
        TileKey::TopQueries => format!("culprit top {c}"),
        TileKey::Waits | TileKey::Health => format!("culprit waits {c}"),
        TileKey::Now
            if tile.status == TileStatus::Bad || tile.metric("blocked").and_then(|m| m.value).unwrap_or(0.0) > 0.0 =>
        {
            format!("culprit blocking {c}")
        }
        TileKey::Now => format!("culprit live {c}"),
        TileKey::Deadlocks => format!("culprit deadlocks {c}"),
        TileKey::Indexes => format!("culprit indexes {c}"),
        TileKey::Plans => {
            let id = tile.items.first().and_then(|i| i.query_id.as_deref())?;
            format!("culprit explain {c} --query-id {}", shell_word(id))
        }
        TileKey::Statistics => format!("culprit doctor {c}"),
        TileKey::Storage | TileKey::Connections | TileKey::Replication => format!("culprit waits {c}"),
        TileKey::Failures => format!("culprit findings {c}"),
    })
}

fn shell_word(text: &str) -> String {
    if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.:/@".contains(ch)) {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

fn mark(out: &Out, status: TileStatus) -> String {
    match status {
        TileStatus::Bad => out.red("●"),
        TileStatus::Watch => out.yellow("●"),
        TileStatus::Good => out.green("●"),
        TileStatus::Info => out.blue("○"),
        TileStatus::Unavailable => out.dim("○"),
    }
}

fn status_word(status: TileStatus) -> String {
    match status {
        TileStatus::Bad => culprit_core::t!("cli.dashboard.status.bad"),
        TileStatus::Watch => culprit_core::t!("cli.dashboard.status.watch"),
        TileStatus::Good => culprit_core::t!("cli.dashboard.status.good"),
        TileStatus::Info => culprit_core::t!("cli.dashboard.status.info"),
        TileStatus::Unavailable => culprit_core::t!("cli.dashboard.status.unavailable"),
    }
}

const PAD: usize = 18;

fn print_text(d: &Dashboard, out: &Out) {
    println!("{}", out.bold(&format!("{} · {} · {}", d.connection, d.product, d.database)));
    let scanned = age(&d.taken_at).map(|a| culprit_core::t!("cli.dashboard.scanned", age = a)).unwrap_or_default();
    let under = [d.coverage.clone().unwrap_or_default(), crate::output::environment_word(d.environment), scanned]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    println!("{}", out.dim(&under));
    println!();
    if d.attention.is_empty() {
        println!("{}", d.headline);
    } else {
        println!("{} {}", out.bold(&culprit_core::t!("cli.dashboard.needs_a_look")), d.headline);
    }
    let indent = " ".repeat(PAD + 2);
    for tile in &d.tiles {
        println!();
        println!("{} {}{}", mark(out, tile.status), out.bold(&format!("{:<PAD$}", tile.title)), tile.takeaway);
        if let Some(detail) = &tile.detail {
            println!("{indent}{}", out.dim(detail));
        }
        if !tile.metrics.is_empty() && tile.status != TileStatus::Unavailable {
            let line = tile.metrics.iter().map(|m| format!("{} {}", m.label, m.text)).collect::<Vec<_>>().join(" · ");
            println!("{indent}{}", out.dim(&line));
        }
        for item in tile.items.iter().take(3) {
            let value = item.value.as_deref().map(|v| format!("  {}", out.dim(v))).unwrap_or_default();
            let dot = item.status.map(|s| format!("{} ", mark(out, s))).unwrap_or_else(|| "· ".into());
            // Two reads of the same table look alike; the id tells them apart and opens with `culprit query`.
            let id = item
                .query_id
                .as_deref()
                .map(|id| format!("  {}", out.dim(&culprit_core::t!("cli.dashboard.id", id = id))))
                .unwrap_or_default();
            println!("{indent}{dot}{}{value}{id}", item.label);
        }
        if let Some(sql) = &tile.fix_sql {
            // Settings files and multi-line statements keep the tile's indent on every line.
            for line in sql.lines() {
                println!("{indent}{}", out.blue(line));
            }
        }
        if let Some(next) = &tile.next {
            println!("{indent}{}", out.dim(&format!("→ {next}")));
        }
    }
}

fn print_markdown(d: &Dashboard) {
    println!("## {} · {}", d.connection, d.product);
    println!();
    if let Some(coverage) = &d.coverage {
        let when = culprit_core::changes::dated_time(&d.taken_at);
        println!("_{}_", culprit_core::t!("cli.dashboard.coverage", coverage = coverage, when = when));
        println!();
    }
    if d.attention.is_empty() {
        println!("{}", d.headline);
    } else {
        println!("**{}** {}", culprit_core::t!("cli.dashboard.needs_a_look"), d.headline);
    }
    println!();
    for tile in &d.tiles {
        println!("- **{}** ({}): {}", tile.title, status_word(tile.status), tile.takeaway);
        if let Some(detail) = &tile.detail {
            println!("  {detail}");
        }
        for item in tile.items.iter().take(3) {
            let value = item.value.as_deref().map(|v| format!(" — {v}")).unwrap_or_default();
            println!("  - {}{value}", item.label);
        }
        if let Some(sql) = &tile.fix_sql {
            if sql.contains('\n') {
                println!();
                println!("  ```");
                for line in sql.lines() {
                    println!("  {line}");
                }
                println!("  ```");
            } else {
                println!("  `{sql}`");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dashboard_scan_never_opens_an_alias_replaced_after_route_validation() {
        use culprit_core::AuthKind;
        use culprit_workspace::{NewConnection, ProviderConstructionPolicy, ProviderRegistration};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let home = crate::test_home::home("dashboard-captured-scan");
        let factories = Arc::new(AtomicUsize::new(0));
        let calls = factories.clone();
        let ws = Arc::new(
            Workspace::open_in(&home.0, Arc::new(culprit_portable_roster::builtin_roster())).with_provider(
                culprit_core::engine_ids::POSTGRES,
                ProviderRegistration::new(
                    Arc::new(move |_, _| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Err(culprit_core::Error::internal("fixture attempted to open a provider"))
                    }),
                    ProviderConstructionPolicy::DeferredNativeWork,
                    Vec::new(),
                )
                .unwrap(),
            ),
        );
        let connection = |host| NewConnection {
            name: "shop.json".into(),
            input: format!("postgres://reader@{host}/orders").into(),
            auth: Some(AuthKind::None),
            ..Default::default()
        };
        ws.add_connection(connection("original.invalid")).unwrap();
        let mut captured = ws.require_local_saved_report("shop.json").unwrap();
        let replace = ws.clone();
        BEFORE_SCAN.with(|hook| {
            assert!(
                hook.replace(Some(Box::new(move || {
                    replace.replace_connection(connection("replacement.invalid")).unwrap();
                })))
                .is_none()
            );
        });
        let args = DashboardArgs {
            connection: "shop.json".into(),
            window_days: None,
            window: None,
            scan: true,
            no_live: true,
        };
        let refused = from_connection(&ws, &args, &Out::new(Format::Json), &mut captured).await.unwrap_err();
        assert_eq!(refused.code, culprit_core::ErrorCode::NotFound);
        assert_eq!(refused.message, "No connection named 'shop.json'");
        assert_eq!(factories.load(Ordering::SeqCst), 0);
        assert_eq!(ws.connection("shop.json").unwrap().host, "replacement.invalid");
        assert!(!ws.connection_reports_dir("shop.json").join("latest.json").exists());
    }

    #[test]
    fn report_file_refuses_an_excluded_engine_before_dashboard_rendering() {
        let home = std::env::temp_dir();
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap());
        let ws = Workspace::open_in(home, roster);
        let fixture =
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"));
        let error = from_file(&ws, fixture).unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mssql"));
    }

    #[test]
    fn a_dashboard_never_suggests_an_unsupported_deadlock_command() {
        let tile = Tile::new(TileKey::Deadlocks, TileStatus::Unavailable, "History unavailable");
        let roster = culprit_portable_roster::builtin_roster();
        assert!(next(&tile, "native", roster.require(&culprit_core::engine_ids::YUGABYTE).unwrap().spec()).is_none());
        assert_eq!(
            next(&tile, "postgres", roster.require(&culprit_core::engine_ids::POSTGRES).unwrap().spec()).as_deref(),
            Some("culprit deadlocks postgres")
        );
    }
}
