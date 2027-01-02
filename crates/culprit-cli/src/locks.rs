//! `culprit blocking` and `culprit deadlocks`: who blocks whom right now, and recent deadlocks explained.

use std::path::PathBuf;

use clap::Args;
use culprit_checks::case::words;
use culprit_core::{BlockNode, LiveState};
use culprit_model::{
    Engine,
    deadlock::{Deadlock, DeadlockReport},
    disclosure::SqlDisclosure,
    error::{Error, Result},
    format, t,
};
use culprit_workspace::{
    Workspace,
    presentation::{native, records, statement::bounded_template},
};

use crate::output::{Format, Out};

#[derive(Args)]
pub struct DeadlocksArgs {
    /// Connection to read deadlocks from. Omit it with --file.
    pub connection: Option<String>,
    /// How far back: 90m, 24h, 7d.
    #[arg(long, default_value = "24h")]
    pub since: String,
    /// Explain a saved deadlock instead: a SQL Server .xdl file, InnoDB status text or PostgreSQL log lines (`-` reads stdin).
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
}

/// `90m`, `24h`, `7d`, or a bare number of hours, bounded to 90 days. Only an argument of the command gets here, so an
/// error says what was typed.
pub fn parse_since(text: &str) -> Result<f64> {
    use culprit_workspace::window::SinceParseError;

    culprit_workspace::window::parse_since_hours(text).map_err(|error| match error {
        SinceParseError::Unreadable => {
            Error::invalid(t!("cli.since.unreadable", text = text)).with_hint(t!("cli.since.hint"))
        }
        SinceParseError::UnknownUnit => {
            let unit = text.trim().trim_start_matches(|c: char| !c.is_ascii_alphabetic());
            Error::invalid(t!("cli.since.unit", unit = unit)).with_hint(t!("cli.since.hint"))
        }
        SinceParseError::NotPositive => Error::invalid(t!("cli.since.positive")),
        SinceParseError::TooLong => {
            Error::invalid(t!("model.window_input.too_long", text = text)).with_hint(t!("cli.since.hint"))
        }
    })
}

pub async fn blocking(ws: &Workspace, connection: &str, out: &Out) -> Result<u8> {
    let prepared = ws.execution().live_now(&ws.connections().select(connection)?).await?;
    let live = prepared.view();
    if out.format() == Format::Json {
        out.value(&records::blocking(live));
        return Ok(0);
    }
    print_blocking(live, prepared.engine(), prepared.active_session_count(), out);
    Ok(0)
}

fn print_blocking(live: &LiveState, engine: Engine, active: usize, out: &Out) {
    for shortage in &live.finished.shortages {
        out.line(native::live_shortage(&engine.id(), shortage));
        out.line("");
    }
    let chains = live.blocking.as_ref().map(|blocking| &blocking.chains[..]).unwrap_or_default();
    if chains.is_empty() {
        if live.blocking_incomplete() {
            out.line(t!("cli.blocking.incomplete"));
        } else if live.finished.shortages.is_empty() {
            return out.line(t!("cli.blocking.none", n = active, count = active.to_string()));
        } else {
            return;
        }
    }
    // Somebody who waits can be missing beside chains too.
    let notes: Vec<_> = live.all_notes().collect();
    for note in notes.iter().copied() {
        out.line(t!("cli.live.limitation", note = note));
    }
    if !notes.is_empty() && !chains.is_empty() {
        out.line("");
    }
    let policy = SqlDisclosure::redacted(engine);
    for chain in chains {
        out.line(out.bold(&chain.headline));
        print_node(&chain.tree, out, policy, 0);
        for sentence in chain.case.iter().flat_map(|case| words::confidence(&case.confidence)) {
            out.line(format_args!("  {}", sentence.render()));
        }
        out.line(format_args!("  {}", out.dim(&chain.advice)));
        out.line("");
    }
}

const BLOCKING_SQL_CHARS: usize = 90;
const DEADLOCK_SQL_CHARS: usize = 100;

/// Local terminal text is already admitted. Clip before flattening so line comments and
/// quoted names retain their original token boundaries.
fn single_line(sql: Option<&str>, policy: SqlDisclosure, max_chars: usize) -> String {
    bounded_template(sql.unwrap_or_default(), policy, max_chars).split_whitespace().collect::<Vec<_>>().join(" ")
}

fn node_line(node: &BlockNode, out: &Out, policy: SqlDisclosure, depth: usize) -> String {
    let s = node.context.as_ref();
    let prefix = if depth == 0 { "  ".to_string() } else { format!("{}└─ ", "   ".repeat(depth)) };
    let state = match (depth, s) {
        (0, Some(s)) => s.state.clone(),
        (_, Some(s)) => match s.wait_ms.or(s.elapsed_ms) {
            Some(ms) => t!("cli.blocking.waits", duration = format::duration(ms)),
            None => t!("cli.blocking.waiting"),
        },
        // Its name says all there is to know: no session holds it.
        (_, None) if node.transaction.is_some() => String::new(),
        (_, None) => t!("cli.blocking.not_visible"),
    };
    let lock = node.waits_for.as_deref().unwrap_or_default().to_owned();
    let who = s
        .map(|s| {
            let user = s.user.clone().unwrap_or_default();
            let host = s.host.as_deref().map(|h| format!("@{h}")).unwrap_or_default();
            let app = s.application.as_deref().map(|a| format!(" · {a}")).unwrap_or_default();
            format!("{user}{host}{app}")
        })
        .unwrap_or_default();
    let maintenance = s.and_then(|s| s.maintenance).map(culprit_model::MaintenanceKind::label).unwrap_or_default();
    let (words, sql) = s.map(crate::output::session_work).unwrap_or_default();
    let sql = single_line(sql, policy, BLOCKING_SQL_CHARS);
    let detail = [state, lock, who, maintenance, words.unwrap_or_default()]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    let name = node.transaction.as_ref().unwrap_or(&node.session);
    format!("{prefix}{}  {}  {}", out.bold(name), detail, out.dim(&sql))
}

fn print_node(node: &BlockNode, out: &Out, policy: SqlDisclosure, depth: usize) {
    out.line(format_args!("{}", node_line(node, out, policy, depth)));
    for child in &node.children {
        print_node(child, out, policy, depth + 1);
    }
}

pub async fn deadlocks(ws: &Workspace, args: DeadlocksArgs, out: &Out) -> Result<u8> {
    let (report, policy) = match (&args.file, &args.connection) {
        (Some(path), _) => {
            let bytes = crate::input::bytes_or_stdin(path, culprit_plans::MAX_PLAN_BYTES as u64)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| crate::input::invalid_file(path, std::io::ErrorKind::InvalidData.into()))?;
            let (deadlocks, policy) = culprit_workspace::plan_io::deadlocks_with_policy(text, ws.roster())?;
            (
                DeadlockReport { deadlocks, source: t!("cli.deadlocks.from_file"), ..Default::default() },
                SqlDisclosure::redacted(*policy),
            )
        }
        (None, Some(connection)) => {
            let since_hours = parse_since(&args.since)?;
            let connections = ws.connections();
            let selected = connections.select(connection)?;
            let source = ws.local_saved_report_for(&selected)?;
            (source.deadlocks(since_hours).await?, SqlDisclosure::redacted(source.engine()?))
        }
        (None, None) => return Err(Error::invalid(t!("cli.deadlocks.name_one"))),
    };
    if out.format() == Format::Json {
        out.value(&records::deadlocks(&report, policy)?);
        return Ok(0);
    }
    let local = culprit_model::AdvicePresentation {
        disclosure: culprit_model::AdviceDisclosure::Granted,
        ..policy.advice_presentation()
    };
    let fixes = report.deadlocks.iter().map(|graph| graph.present_fixes(local)).collect::<Result<Vec<_>>>()?;
    out.line(format_args!("{}", report_count_line(&report)));
    if !report.has_database_scope() {
        out.line(out.dim(&t!("evidence.deadlocks.database_scope")));
    }
    if let Some(note) = &report.note {
        out.line(out.dim(note));
    }
    for (d, fixes) in report.deadlocks.iter().zip(fixes) {
        out.line("");
        print_deadlock(d, out, policy, fixes);
    }
    Ok(0)
}

/// The source's native database counter or returned history population, without assigning shared incidents to it.
fn report_count_line(report: &DeadlockReport) -> String {
    let retained = report.recent_only && report.counted.is_none();
    if report.has_database_scope() && retained && report.deadlocks.is_empty() {
        return t!("evidence.deadlocks.none_retained");
    }
    if !report.has_database_scope() || retained {
        return t!(
            "cli.deadlocks.history_graphs",
            n = report.deadlocks.len(),
            count = report.deadlocks.len().to_string()
        );
    }
    if report.deadlocks.is_empty()
        && let Some(counted) = report.counted
    {
        return t!("cli.deadlocks.database_counted", n = counted, count = format::count(counted));
    }
    count_line(report.deadlocks.len(), report.since_hours, &report.source)
}

/// "2 deadlocks in the last 24 hours (Query Store).": how many deadlocks were found, over what and where.
fn count_line(n: usize, since_hours: f64, source: &str) -> String {
    let count = n.to_string();
    let window = (since_hours > 0.0).then(|| hours_phrase(since_hours));
    match (window, source.is_empty()) {
        (None, true) => t!("cli.deadlocks.count", n = n, count = count),
        (None, false) => t!("cli.deadlocks.count_source", n = n, count = count, source = source),
        (Some(window), true) => t!("cli.deadlocks.count_window", n = n, count = count, window = window),
        (Some(window), false) => {
            t!("cli.deadlocks.count_window_source", n = n, count = count, window = window, source = source)
        }
    }
}

/// "the last 24 hours": the period read, worded whole per unit. Whole days from two days, whole hours from one, minutes
/// under that; not `culprit_core::last_span`, which rounds a period differently.
fn hours_phrase(hours: f64) -> String {
    if hours >= 48.0 && (hours / 24.0).fract() == 0.0 {
        let days = hours / 24.0;
        t!("cli.deadlocks.last_days", n = days, count = format!("{days:.0}"))
    } else if hours >= 1.0 {
        t!("cli.deadlocks.last_hours", n = hours.round(), count = format!("{hours:.0}"))
    } else {
        let minutes = hours * 60.0;
        t!("cli.deadlocks.last_minutes", n = minutes.round(), count = format!("{minutes:.0}"))
    }
}

fn print_deadlock(
    d: &Deadlock,
    out: &Out,
    policy: SqlDisclosure,
    fixes: Vec<(&culprit_model::deadlock::DeadlockFix, Option<String>)>,
) {
    let when = d.at.as_deref().map(|t| format!("{} ", t.replace('T', " ").trim_end_matches('Z')));
    out.line(format_args!("{}{}", out.dim(when.as_deref().unwrap_or_default()), out.bold(&d.headline)));
    if when.is_none() {
        out.line(format_args!("  {}", out.dim(&t!("cli.deadlocks.time_unknown"))));
    }
    out.line(format_args!("  {}", d.explanation));
    for p in &d.processes {
        let rolled_back = t!("cli.deadlocks.rolled_back");
        let tag = if p.victim { out.red(&rolled_back) } else { " ".repeat(rolled_back.chars().count()) };
        let who = [
            p.session.as_deref().map(|s| t!("cli.deadlocks.session", session = s)),
            p.application.clone().map(String::from),
            p.login.clone().map(String::from),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        let sql = single_line(p.statement.as_deref(), policy, DEADLOCK_SQL_CHARS);
        out.line(format_args!("  {tag}  {who}"));
        if !sql.is_empty() {
            out.line(format_args!("               {}", out.dim(&sql)));
        }
    }
    for (i, (fix, sql)) in fixes.into_iter().enumerate() {
        out.line(format_args!("  {}. {}: {}", i + 1, out.bold(&fix.title), fix.detail));
        if let Some(sql) = sql {
            out.line(format_args!("     {sql}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Seek;

    use culprit_core::LiveState;
    use culprit_model::{
        deadlock::{Deadlock, DeadlockReport},
        t,
    };
    use culprit_protocol::{ActivityWaitOwner, SessionStatementContext, TransactionWaitOwner};
    use serde_json::json;

    use super::*;

    fn test_policy() -> SqlDisclosure {
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        SqlDisclosure::redacted(engine)
    }

    #[test]
    fn lock_text_previews_clip_at_complete_tokens_before_flattening() {
        let query = format!("SELECT\n\"{}\" FROM requests", "embedded name ".repeat(20));
        for chars in [BLOCKING_SQL_CHARS, DEADLOCK_SQL_CHARS] {
            assert_eq!(single_line(Some(&query), test_policy(), chars), "SELECT…");
            assert_eq!(single_line(Some("SELECT\n1"), test_policy(), chars), "SELECT 1");
        }
    }

    #[test]
    fn shared_and_unknown_summaries_count_returned_graphs_without_claiming_database_absence() {
        for scope in [None, Some(culprit_model::MeasurementScope::Server)] {
            let mut report = DeadlockReport {
                scope,
                source: "pg_stat_database".into(),
                counted: Some(72.0),
                since_hours: 24.0,
                ..Default::default()
            };
            assert_eq!(report_count_line(&report), "The source returned 0 recorded deadlock graphs.");
            report.deadlocks.push(Deadlock::new("copied database label", None, vec![], vec![]));
            assert_eq!(report_count_line(&report), "The source returned 1 recorded deadlock graph.");
            assert_eq!(report.deadlocks.len(), 1, "the history remains available for explanation");
        }
    }

    #[test]
    fn limited_database_windows_report_only_the_graphs_the_source_retained() {
        let mut report = DeadlockReport {
            scope: Some(culprit_model::MeasurementScope::Database),
            since_hours: 24.0,
            recent_only: true,
            ..Default::default()
        };
        assert_eq!(report_count_line(&report), "No deadlock graphs were retained for this window.");
        report.deadlocks.push(Deadlock::new("source", None, vec![], vec![]));
        assert_eq!(report_count_line(&report), "The source returned 1 recorded deadlock graph.");
    }

    #[test]
    fn a_deadlock_says_when_it_happened_or_that_nobody_knows() {
        let printed = |at: Option<&str>| {
            let mut graph = Deadlock::new("source", at.map(Into::into), vec![], vec![]);
            graph.headline = "Two sessions deadlocked".into();
            let mut file = tempfile::tempfile().unwrap();
            let out = Out::plain(Format::Text, Some(file.try_clone().unwrap()));
            print_deadlock(&graph, &out, test_policy(), vec![]);
            out.flush().unwrap();
            file.rewind().unwrap();
            std::io::read_to_string(file).unwrap()
        };
        assert!(printed(Some("2026-10-11T12:01:00Z")).starts_with("2026-10-11 12:01:00 Two sessions deadlocked\n"));
        assert!(printed(None).starts_with("Two sessions deadlocked\n  Time unknown\n"));
    }

    #[test]
    fn a_native_database_counter_without_graphs_is_not_reported_as_no_deadlocks() {
        let mut report = DeadlockReport {
            scope: Some(culprit_model::MeasurementScope::Database),
            counted: Some(72.0),
            since_hours: 24.0,
            ..Default::default()
        };
        assert_eq!(report_count_line(&report), "The database source counted 72 deadlocks.");
        report.counted = Some(0.0);
        assert_eq!(report_count_line(&report), "The database source counted 0 deadlocks.");
        report.counted = None;
        assert_eq!(report_count_line(&report), "No deadlocks in the last 24 hours.");
    }

    fn blocking_live(unresolved: &[ActivityWaitOwner]) -> LiveState {
        let sessions: Vec<culprit_protocol::Session> = serde_json::from_value(json!([
            {"id":"20","state":"active","sql":"SELECT original_head","application":"original-owner-program","user":"original-owner-login","host":"original-owner-host"},
            {"id":"10","state":"active","blocked_by":"20","waiting_on_lock":true,"sql":"SELECT waiting_request","wait_ms":5000.0}
        ])).unwrap();
        let blocking = culprit_core::blocking::analyze_in(
            culprit_portable_roster::builtin_roster()
                .require(&culprit_portable_roster::engine_ids::POSTGRES)
                .unwrap()
                .spec(),
            &sessions,
            &[],
            unresolved,
        );
        LiveState {
            finished: Default::default(),
            activity_census: None,
            session_census: None,
            session_action_route: None,
            taken_at: "2026-11-15T10:00:00Z".into(),
            sessions,
            blocking,
            notes: vec![],
            waits: vec![],
            session_actions: vec![],
            session_actions_note: None,
        }
    }

    fn printed(live: &LiveState) -> String {
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let mut file = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Text, Some(file.try_clone().unwrap()));
        print_blocking(live, engine, 3, &out);
        out.flush().unwrap();
        file.rewind().unwrap();
        std::io::read_to_string(file).unwrap()
    }

    #[test]
    fn what_is_missing_stands_before_the_chains() {
        let mut live = blocking_live(&[]);
        let chains = printed(&live);
        assert!(chains.starts_with(live.blocking.as_ref().unwrap().chains[0].headline.as_str()));
        live.blocking.as_mut().unwrap().note = Some("The question about the locks ran out of time.".into());
        live.finished.unseen_sessions = Some("The login reader can't see others.".into());
        assert_eq!(
            printed(&live),
            format!(
                "Collection limitation: The login reader can't see others.\n\
                 Collection limitation: The question about the locks ran out of time.\n\n{chains}"
            )
        );
    }

    /// Somebody looks for the reason of an incident, and would look elsewhere.
    #[test]
    fn nobody_reads_that_nothing_is_blocked_if_the_login_cannot_see_who_waits() {
        let mut live = blocking_live(&[]);
        (live.blocking, live.sessions) = (None, vec![]);
        assert_eq!(printed(&live), "Nothing is blocked: 3 active sessions, none waiting on another.\n");
        live.finished.unseen_sessions = Some("The login reader can't see others.".into());
        assert_eq!(
            printed(&live),
            "No blocking chain was established; lock visibility is incomplete.\n\
             Collection limitation: The login reader can't see others.\n"
        );
        assert_eq!(records::blocking(&live)["incomplete"], true);
        assert_eq!(records::blocking(&live)["notes"], json!(["The login reader can't see others."]));
    }

    #[test]
    fn blocking_output_uses_the_qualified_context_without_rejoining_independent_sessions() {
        let mut live = blocking_live(&[]);
        live.sessions[0].sql = Some("DELETE FROM later_request".into());
        live.sessions[0].application = Some("later-program".into());
        let response = records::blocking(&live);
        assert!(response.get("sessions").is_none(), "qualified contexts live only under their tree nodes");
        assert_eq!(response["chains"][0]["tree"]["context"]["sql"], "SELECT original_head");
        let output = response.to_string();
        assert!(!output.contains("later_request") && !output.contains("later-program"));
        let text =
            node_line(&live.blocking.as_ref().unwrap().chains[0].tree, &Out::new(Format::Json), test_policy(), 0);
        assert!(text.contains("original_head") && text.contains("original-owner-program"));
        assert!(!text.contains("later_request") && !text.contains("later-program"));
    }

    #[test]
    fn a_shortage_is_printed_with_who_has_it_and_what_that_session_runs() {
        use culprit_core::model::live_fixture::{HAS_MEMORY, WAITS_FOR_MEMORY, waits_for_query_memory};
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let mut live = blocking_live(&[]);
        live.activity_census = Some(Box::new(waits_for_query_memory("SELECT name FROM people ORDER BY name")));
        live.finish_read(engine.spec());
        let [shortage] = &live.finished.shortages[..] else { panic!("{:?}", live.finished.shortages) };
        let text = native::live_shortage(&engine.id(), shortage);
        assert!(text.starts_with(shortage.headline.as_str()), "{text}");
        for words in [HAS_MEMORY, WAITS_FOR_MEMORY, "FROM people"] {
            assert!(text.contains(words), "{words} is missing in {text}");
        }
        assert_eq!(records::blocking(&live)["shortages"][0], json!(shortage));
    }

    #[test]
    fn the_last_sql_of_an_idle_blocker_is_never_shown_as_what_it_runs() {
        let mut live = blocking_live(&[]);
        let tree = &mut live.blocking.as_mut().unwrap().chains[0].tree;
        let mut line = |context| {
            tree.context.as_mut().unwrap().sql_context = context;
            node_line(tree, &Out::new(Format::Json), test_policy(), 0)
        };
        for (context, words) in [
            (SessionStatementContext::PreviousStatement, "Last statement, not necessarily the cause"),
            (SessionStatementContext::PriorSessionBatch, "Last batch, not necessarily the cause"),
        ] {
            let line = line(Some(context));
            assert!(line.contains(words) && line.contains("original_head"), "{line}");
        }
        assert!(!line(Some(SessionStatementContext::CurrentRequest)).contains("not necessarily"));
    }

    #[test]
    fn a_blocker_without_a_current_statement_shows_its_batch_or_its_procedure() {
        use culprit_model::{NativeIdentity, plan::DefinitionPayload};
        use culprit_protocol::activity::{CodeContent, CodeIdentity, CodePhase, RequestCode};
        let mut live = blocking_live(&[]);
        let tree = &mut live.blocking.as_mut().unwrap().chains[0].tree;
        let batch = DefinitionPayload::from_redacted_text("UPDATE stock SET n = 1;\nDELETE FROM basket".into());
        for (phase, content, shown) in [
            (CodePhase::Compiling, CodeContent::Batch { text: batch }, ["still compiling", "DELETE FROM basket"]),
            (
                CodePhase::Ended,
                CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None),
                ["had ended", "The request was in dbo.close_day."],
            ),
        ] {
            let context = tree.context.as_mut().unwrap();
            context.sql = None;
            let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
            context.code = Some(RequestCode { identity, content, phase });
            let line = node_line(tree, &Out::new(Format::Json), test_policy(), 0);
            assert!(shown.into_iter().all(|words| line.contains(words)), "{line}");
        }
    }

    #[test]
    fn an_unqualified_blocker_keeps_topology_without_its_independent_client_or_sql() {
        let live = blocking_live(&[ActivityWaitOwner::Session { id: "20".into(), generation: None }]);
        let response = records::blocking(&live);
        assert_eq!(response["waiting"], 1);
        assert_eq!(response["chains"][0]["tree"]["session"], "20");
        assert!(response["chains"][0]["tree"]["context"].is_null());
        assert_eq!(response["chains"][0]["tree"]["children"][0]["context"]["sql"], "SELECT waiting_request");
        let output = response.to_string();
        for private in ["original_head", "original-owner-program", "original-owner-login", "original-owner-host"] {
            assert!(!output.contains(private));
        }
        let text =
            node_line(&live.blocking.as_ref().unwrap().chains[0].tree, &Out::new(Format::Json), test_policy(), 0);
        assert!(text.contains(&t!("cli.blocking.not_visible")));
        assert!(!text.contains("original_head") && !text.contains("original-owner-program"));
        assert_eq!(
            live.sessions[0].sql.as_deref(),
            Some("SELECT original_head"),
            "keep the independent original observation"
        );
    }

    #[test]
    fn a_transaction_that_no_session_holds_is_named_above_whoever_waits_for_it() {
        let mut live = blocking_live(&[]);
        live.sessions.remove(0);
        live.sessions[0].blocked_by = Some("0".into());
        live.sessions[0].wait = Some("Lock: transactionid".into());
        let lock = culprit_core::LockWait {
            session: "10".into(),
            mode: Some("RowExclusiveLock".into()),
            resource: Some("relation".into()),
            object: Some("shop.orders".into()),
            index: None,
            native: None,
        };
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        live.blocking = culprit_core::blocking::analyze_in(
            engine.spec(),
            &live.sessions,
            &[lock],
            &[ActivityWaitOwner::Transaction { native_id: "0".into(), owner: TransactionWaitOwner::Prepared }],
        );
        let tree = &live.blocking.as_ref().unwrap().chains[0].tree;
        let out = Out::new(Format::Json);
        assert_eq!(node_line(tree, &out, test_policy(), 0).trim_end(), "  Prepared transaction");
        let waiter = &tree.children[0];
        let line = node_line(waiter, &out, test_policy(), 1);
        assert!(line.starts_with("   └─ 10  waits 5.0 s · "), "{line}");
        assert!(line.contains(waiter.waits_for.as_deref().unwrap()) && line.contains("shop.orders"), "{line}");
    }

    #[test]
    fn spans_read_like_people_write_them() {
        assert_eq!(parse_since("24h").unwrap(), 24.0);
        assert_eq!(parse_since("90m").unwrap(), 1.5);
        assert_eq!(parse_since("7d").unwrap(), 168.0);
        assert_eq!(parse_since("6").unwrap(), 6.0);
        for (typed, said) in [
            ("soon", "Can't read `soon` as a time span"),
            (" 3 Weeks", "Unknown time unit `Weeks`"),
            ("91d", "\"91d\" is longer than the 90 days a scan reads at most."),
            ("0h", "The time span must be positive"),
        ] {
            assert_eq!(parse_since(typed).unwrap_err().message, said);
        }
        assert_eq!(parse_since("90d").unwrap(), 2160.0);
        for rejected in ["0m", "-1h", "NaN", "91d", "999999d", "1e100d"] {
            assert!(parse_since(rejected).is_err(), "since={rejected}");
        }
        assert_eq!(hours_phrase(24.0), "the last 24 hours");
        assert_eq!(hours_phrase(168.0), "the last 7 days");
        // How many were found, over what and where, as it was said before its words moved into the catalog.
        assert_eq!(count_line(0, 0.0, ""), "No deadlocks.");
        assert_eq!(count_line(0, 0.0, "file"), "No deadlocks (file).");
        assert_eq!(count_line(0, 24.0, "file"), "No deadlocks in the last 24 hours (file).");
        assert_eq!(count_line(1, 168.0, "Query Store"), "1 deadlock in the last 7 days (Query Store).");
        assert_eq!(count_line(2, 1.0, ""), "2 deadlocks in the last 1 hour.");
        assert_eq!(count_line(2, 0.5, ""), "2 deadlocks in the last 30 minutes.");
        assert_eq!(count_line(12, 50.0, ""), "12 deadlocks in the last 50 hours.");
    }
}
