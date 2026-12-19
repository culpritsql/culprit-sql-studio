//! `culprit dashboard`: one database at a glance. Each tile is one plain sentence, the numbers behind it, the rows to
//! open and the command to run next, the same as the app's dashboard.

use clap::Args;
use culprit_model::reports::dashboard::{Dashboard, Tile, TileAction, TileKey, TileStatus};
use culprit_model::{disclosure::SqlDisclosure, error::Result, snapshot_options::SnapshotOptions};
use culprit_workspace::{
    Workspace,
    presentation::{
        dashboard::{self, DashboardIdentities},
        mask::IdentityMasker,
    },
};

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
    #[arg(long, value_parser = crate::parse_window_days_arg)]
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
        let saved = Target::Saved(&args.connection);
        let (dashboard, target) = match select_report_source(ws, &args.connection, None)? {
            ReportSource::File(path) => {
                if args.scan || args.window.is_some() || args.window_days.is_some() {
                    return Err(culprit_model::Error::invalid(culprit_model::t!("cli.dashboard.file_options")));
                }
                (from_file(ws, path)?, Target::File(path))
            }
            ReportSource::Alias => {
                (from_connection(ws, &args, out, &mut ws.require_local_saved_report(&args.connection)?).await?, saved)
            }
            ReportSource::Saved(mut source) => (from_connection(ws, &args, out, &mut source).await?, saved),
        };
        print_dashboard(dashboard, target, out, ws.roster())?;
        Ok(0)
    })
}

fn from_file(ws: &Workspace, path: &std::path::Path) -> Result<Dashboard> {
    let report = ws.reports().analyze_file(path)?;
    let admitted = culprit_workspace::resolve_report(&report, ws.roster())?;
    let mut dashboard = culprit_workspace::dashboard_report_in(&admitted);
    let engine = admitted.snapshot().engine();
    let policy = SqlDisclosure::redacted(engine);
    // Detached input cannot select a workspace key by claiming a connection name.
    let identities = DashboardIdentities::from_report(&report);
    dashboard::project(&mut dashboard, engine, policy, &IdentityMasker::unstamped(), &identities)?;
    Ok(dashboard)
}

async fn from_connection(
    ws: &Workspace,
    args: &DashboardArgs,
    out: &Out,
    source: &mut culprit_workspace::LocalSavedReport<'_>,
) -> Result<Dashboard> {
    let window = crate::resolve_window_minutes(args.window, args.window_days)?;
    if args.scan {
        source.require_current()?;
        let defaults = SnapshotOptions::default();
        let options = defaults.clone().with_window_minutes(window.unwrap_or(defaults.window_in_minutes()))?;
        out.progress(&culprit_model::t!("cli.scanning", connection = &args.connection));
        let selected = &mut *source;
        let options = &options;
        let attempt = ws
            .scan_attempt(move |operation| {
                #[cfg(test)]
                BEFORE_SCAN.with(|hook| {
                    if let Some(change) = hook.take() {
                        change();
                    }
                });
                selected.scan(options, operation)
            })
            .await?;
        // A replaced route cannot publish even the progress receipt of its original operation.
        source.require_current()?;
        let (_, acquisition) = crate::commands::finish_scan(attempt, out)?;
        if let Some(current) = &acquisition {
            out.current_acquisition(current);
        }
    }
    let selected = source.dashboard(window, !args.no_live).await?;
    let policy = SqlDisclosure::redacted(selected.engine());
    let dashboard = selected.present(policy, || source.identity_masker())?;
    source.require_current()?;
    Ok(dashboard)
}

#[cfg(test)]
thread_local! {
    static BEFORE_SCAN: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

#[derive(Clone, Copy)]
enum Target<'a> {
    Saved(&'a str),
    File(&'a std::path::Path),
}

fn print_dashboard(
    mut dashboard: Dashboard,
    target: Target<'_>,
    out: &Out,
    roster: &culprit_model::Roster,
) -> Result<()> {
    let engine = roster.require(&dashboard.engine)?;
    let policy = SqlDisclosure::redacted(engine);
    for tile in &mut dashboard.tiles {
        tile.next = next(tile, target, engine.spec());
    }
    match out.format() {
        Format::Json | Format::Sarif => {
            out.value(&culprit_model::present_json_value(&dashboard, policy.advice_presentation())?)
        }
        Format::Md => print_markdown(&dashboard, out, policy)?,
        Format::Text => print_text(&dashboard, out, policy)?,
    }
    Ok(())
}

fn next(tile: &Tile, target: Target<'_>, profile: &culprit_model::Profile) -> Option<String> {
    let c = match target {
        Target::Saved(alias) => shell_word(alias),
        Target::File(path) => {
            let file = path.to_str()?;
            // Qualify a bare filename so a later saved alias cannot change what the command reads.
            if file.starts_with('-') || path.components().count() == 1 {
                shell_word(&format!("./{file}"))
            } else {
                shell_word(file)
            }
        }
    };
    Some(match tile.next_action(profile)? {
        TileAction::Findings => format!("culprit findings {c}"),
        TileAction::TopQueries => format!("culprit top {c}"),
        TileAction::IndexAdvice => format!("culprit indexes {c}"),
        TileAction::Waits if matches!(target, Target::File(_)) => format!("culprit waits --file {c}"),
        _ if matches!(target, Target::File(_)) => return None,
        TileAction::Compare => format!("culprit changes {c}"),
        TileAction::Waits => format!("culprit waits {c}"),
        TileAction::Blocking => format!("culprit blocking {c}"),
        TileAction::Live => format!("culprit live {c}"),
        TileAction::Deadlocks => format!("culprit deadlocks {c}"),
        TileAction::Plan(id) => format!("culprit explain {c} --query-id {}", shell_word(id)),
        TileAction::Statistics => format!("culprit doctor {c}"),
        TileAction::ConfigureQueryLog => format!("culprit conn set {c} --query-log <file>"),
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
        TileStatus::Bad => culprit_model::t!("cli.dashboard.status.bad"),
        TileStatus::Watch => culprit_model::t!("cli.dashboard.status.watch"),
        TileStatus::Good => culprit_model::t!("cli.dashboard.status.good"),
        TileStatus::Info => culprit_model::t!("cli.dashboard.status.info"),
        TileStatus::Unavailable => culprit_model::t!("cli.dashboard.status.unavailable"),
    }
}

/// Coverage prose includes the name of the source. Use the same public period measurement
/// as the dashboard's statistics tile for the human-readable headings.
fn coverage(d: &Dashboard) -> Option<&str> {
    let metric = d.tile(TileKey::Statistics)?.metric("window-hours")?;
    metric.value?;
    Some(metric.text.as_str())
}

const PAD: usize = 18;

fn print_text(d: &Dashboard, out: &Out, policy: culprit_model::disclosure::SqlDisclosure) -> Result<()> {
    out.line(out.bold(&format!("{} · {} · {}", d.connection, d.product, d.database)));
    let scanned = age(&d.taken_at).map(|a| culprit_model::t!("cli.dashboard.scanned", age = a)).unwrap_or_default();
    let under = [coverage(d).unwrap_or_default().to_owned(), crate::output::environment_word(d.environment), scanned]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    out.line(out.dim(&under));
    out.line("");
    if d.attention.is_empty() {
        out.line(format_args!("{}", d.headline));
    } else {
        out.line(format_args!("{} {}", out.bold(&culprit_model::t!("cli.dashboard.needs_a_look")), d.headline));
    }
    let indent = " ".repeat(PAD + 2);
    for tile in &d.tiles {
        out.line("");
        out.line(format_args!(
            "{} {}{}",
            mark(out, tile.status),
            out.bold(&format!("{:<PAD$}", tile.title)),
            tile.takeaway
        ));
        // A public takeaway already contains the numbers. Keep the existing query handles
        // for drill-down without printing a row of placeholders for the withheld subjects.
        for id in tile.items.iter().take(3).filter_map(|item| item.query_id.as_deref()) {
            out.line(format_args!("{indent}· {}", out.dim(&culprit_model::t!("cli.dashboard.id", id = id))));
        }
        if let Some(sql) = &tile.fix_sql {
            let sql = policy.present_suggested(sql)?;
            // Settings files and multi-line statements keep the tile's indent on every line.
            for line in sql.lines() {
                out.line(format_args!("{indent}{}", out.blue(line)));
            }
        }
        if let Some(next) = &tile.next {
            out.line(format_args!("{indent}{}", out.dim(&format!("→ {next}"))));
        }
    }
    Ok(())
}

fn print_markdown(d: &Dashboard, out: &Out, policy: culprit_model::disclosure::SqlDisclosure) -> Result<()> {
    out.line(format_args!("## {} · {}", d.connection, d.product));
    out.line("");
    if let Some(coverage) = coverage(d) {
        let when = culprit_model::changes::dated_time(&d.taken_at);
        out.line(format_args!("_{}_", culprit_model::t!("cli.dashboard.coverage", coverage = coverage, when = when)));
        out.line("");
    }
    if d.attention.is_empty() {
        out.line(format_args!("{}", d.headline));
    } else {
        out.line(format_args!("**{}** {}", culprit_model::t!("cli.dashboard.needs_a_look"), d.headline));
    }
    out.line("");
    for tile in &d.tiles {
        if tile.metrics.is_empty() {
            out.line(format_args!("- **{}** — {}", tile.title, tile.takeaway));
        } else {
            out.line(format_args!("- **{}** ({}) — {}", tile.title, status_word(tile.status), tile.takeaway));
        }
        if let Some(sql) = &tile.fix_sql {
            let sql = policy.present_suggested(sql)?;
            if sql.contains('\n') {
                out.line("");
                out.line(format_args!("  ```"));
                for line in sql.lines() {
                    out.line(format_args!("  {line}"));
                }
                out.line(format_args!("  ```"));
            } else {
                out.line(format_args!("  `{sql}`"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_args() -> DashboardArgs {
        DashboardArgs {
            connection: concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json").into(),
            window_days: None,
            window: None,
            scan: false,
            no_live: true,
        }
    }

    #[tokio::test]
    async fn file_followups_stay_offline_even_if_the_embedded_alias_exists() {
        use std::io::{Read, Seek};
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        for saved in [false, true] {
            if saved {
                ws.connections()
                    .add(culprit_workspace::NewConnection {
                        name: "mssql-demo".into(),
                        input: "postgres://reader@unrelated.invalid/other".into(),
                        ..Default::default()
                    })
                    .unwrap();
            }
            let mut file = tempfile::tempfile().unwrap();
            let out = Out::plain(Format::Json, Some(file.try_clone().unwrap()));
            run(&ws, file_args(), &out).await.unwrap();
            out.flush().unwrap();
            file.rewind().unwrap();
            let mut text = String::new();
            file.read_to_string(&mut text).unwrap();
            let dashboard: serde_json::Value = serde_json::from_str(&text).unwrap();
            let commands: Vec<_> =
                dashboard["tiles"].as_array().unwrap().iter().filter_map(|tile| tile["next"].as_str()).collect();
            let path = shell_word(&file_args().connection);
            assert!(commands.contains(&format!("culprit findings {path}").as_str()));
            for command in commands {
                assert!(
                    ["findings", "top", "indexes", "waits --file"]
                        .iter()
                        .any(|name| command == format!("culprit {name} {path}")),
                    "{command}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_file_dashboard_refuses_scan_and_window_options() {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        for args in [
            DashboardArgs { scan: true, ..file_args() },
            DashboardArgs { window: Some(90), ..file_args() },
            DashboardArgs { window_days: Some(3), ..file_args() },
        ] {
            let error = run(&ws, args, &Out::new(Format::Json)).await.unwrap_err();
            assert_eq!(error.message, culprit_model::t!("cli.dashboard.file_options"));
        }
    }

    #[tokio::test]
    async fn dashboard_scan_never_opens_an_alias_replaced_after_route_validation() {
        use culprit_model::AuthKind;
        use culprit_workspace::{NewConnection, ProviderConstructionPolicy, ProviderRegistration};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let home = crate::test_home::home("dashboard-captured-scan");
        let factories = Arc::new(AtomicUsize::new(0));
        let calls = factories.clone();
        let ws = Arc::new(
            Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
                .with_provider(
                    culprit_portable_roster::engine_ids::POSTGRES,
                    ProviderRegistration::new(
                        culprit_portable_roster::engine_ids::POSTGRES,
                        Arc::new(move |_, _| {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Err(culprit_model::error::Error::internal("fixture attempted to open a provider"))
                        }),
                        ProviderConstructionPolicy::DeferredNativeWork,
                        Vec::new(),
                    )
                    .unwrap(),
                )
                .unwrap(),
        );
        let connection = |host| NewConnection {
            name: "shop.json".into(),
            input: format!("postgres://reader@{host}/orders").into(),
            auth: Some(AuthKind::NONE),
            ..Default::default()
        };
        ws.connections().add(connection("original.invalid")).unwrap();
        let mut captured = ws.require_local_saved_report("shop.json").unwrap();
        let replace = ws.clone();
        BEFORE_SCAN.with(|hook| {
            assert!(
                hook.replace(Some(Box::new(move || {
                    replace.connections().replace(connection("replacement.invalid")).unwrap();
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
        assert_eq!(refused.code, culprit_model::error::ErrorCode::NotFound);
        assert_eq!(refused.message, "No connection named 'shop.json'");
        assert_eq!(factories.load(Ordering::SeqCst), 0);
        assert_eq!(ws.connections().get("shop.json").unwrap().host, "replacement.invalid");
        assert!(!ws.reports().directory("shop.json").unwrap().join("latest.json").exists());
    }

    #[tokio::test]
    async fn dashboard_uses_saved_finding_links_only_for_the_selected_owner() {
        use culprit_model::{AuthKind, REDACTED_PLACEHOLDER, SensitiveKind};
        use culprit_workspace::{NewConnection, reports, secrets::Memory};
        use std::{path::Path, sync::Arc};

        let root = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let ws = Workspace::create_in(root.path().join("workspace"), roster, Arc::new(Memory::default())).unwrap();
        let fixture = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"));
        let report = ws.reports().analyze_file(fixture).unwrap();
        let name = &report.snapshot.connection;
        ws.connections()
            .add(NewConnection {
                name: name.clone(),
                input: "mssql://reader@replay.invalid/culprit_demo".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        reports::save_for_connection(&ws, name, &report).unwrap();
        let args =
            DashboardArgs { connection: name.clone(), window_days: None, window: None, scan: false, no_live: true };
        let out = Out::new(Format::Json);
        let mut source = ws.require_local_saved_report(name).unwrap();
        let saved = from_connection(&ws, &args, &out, &mut source).await.unwrap();
        let masker = source.identity_masker().unwrap();
        assert_eq!(saved.database, masker.mask(SensitiveKind::DatabaseName, &report.snapshot.server.database));
        let current = source.report().unwrap().unwrap();
        let admitted = culprit_workspace::resolve_report(&current, ws.roster()).unwrap();
        let published = culprit_workspace::presentation::disclosure::report(&admitted).unwrap();
        let links = saved.tiles.iter().flat_map(|tile| &tile.items).filter_map(|item| item.finding_id.as_deref());
        assert!(links.clone().next().is_some());
        for link in links {
            assert!(published.findings.iter().any(|finding| finding.id == link), "{link}");
        }

        // Neither the file's connection name nor a copy placed in the saved directory proves ownership.
        let detached = from_file(&ws, fixture).unwrap();
        assert_eq!(detached.database, REDACTED_PLACEHOLDER);
        reports::save(&ws.reports().directory(name).unwrap(), &report).unwrap();
        let unowned = from_connection(&ws, &args, &out, &mut source).await.unwrap();
        assert_eq!(unowned.database, REDACTED_PLACEHOLDER);
    }

    #[test]
    fn report_file_refuses_an_excluded_engine_before_dashboard_rendering() {
        let home = std::env::temp_dir();
        let roster = std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[]).unwrap());
        let ws = Workspace::open_in(home, roster);
        let fixture =
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"));
        let error = from_file(&ws, fixture).unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(error.message, "Can't tell which database engine this is");
        assert_eq!(error.hint.as_deref(), Some("mssql"));
    }

    #[test]
    fn a_dashboard_never_suggests_an_unsupported_deadlock_command() {
        let tile = Tile::new(TileKey::Deadlocks, TileStatus::Unavailable, "History unavailable");
        let roster = culprit_portable_roster::builtin_roster();
        assert!(
            next(
                &tile,
                Target::Saved("native"),
                roster.require(&culprit_portable_roster::engine_ids::YUGABYTE).unwrap().spec()
            )
            .is_none()
        );
        assert_eq!(
            next(
                &tile,
                Target::Saved("postgres"),
                roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().spec()
            )
            .as_deref(),
            Some("culprit deadlocks postgres")
        );
    }
}
