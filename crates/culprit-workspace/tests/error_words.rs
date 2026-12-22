//! What a person is told when something can't be done, word for word: the errors and hints of reading plans, saved
//! queries, connections, reports, exports, imports, query logs and statements Culprit refuses to run, and the notes an
//! import leaves. Their words come from the language catalog (locales/en.json); the pin in `tests/words/` holds the
//! English to what they said when it was in code. None of these needs a database: each is refused before connecting.

use crate::fixture_admission::parse_plan_fixture as parse_plan;
use std::path::{Path, PathBuf};

use culprit_model::{AuthKind, Environment, SessionAction, error::Error, interactive::ExplainMode};
use culprit_plans as plans;
use culprit_workspace::export::{ExportFormat, ExportOptions};
use culprit_workspace::import::{self, ImportCandidate, ImportSource};
use culprit_workspace::saved::SaveQuery;
use culprit_workspace::{NewConnection, Workspace};

use crate::export_words::pin;

#[path = "../../../tests/support/paths.rs"]
mod paths;

struct Home(PathBuf);
impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn home(tag: &str) -> Home {
    let dir = std::env::temp_dir().join(format!("culprit-error-words-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Home(dir)
}

/// An error as a person reads it, with the temporary folder it names left out.
fn said(dir: &Path, what: &str, result: Result<impl Sized, Error>) -> String {
    let error = match result {
        Ok(_) => return format!("{what}: no error"),
        Err(e) => e,
    };
    let text = format!(
        "{what}: [{:?}] {}{}",
        error.code,
        error.message,
        error.hint.map(|h| format!("\n  hint: {h}")).unwrap_or_default()
    );
    paths::normalize(&text, &[(dir, "<dir>")])
}

fn connection(name: &str, input: &str, environment: Environment) -> NewConnection {
    NewConnection {
        name: name.into(),
        input: input.into(),
        environment,
        auth: Some(AuthKind::NONE),
        ..Default::default()
    }
}

#[test]
fn plans_that_dont_read_say_what_they_said() {
    let dir = Path::new("/nowhere");
    let mut out = Vec::new();
    for (what, input) in [
        ("words", "hello world"),
        ("html", "<html><body/></html>"),
        ("yaml", "- Plan:\n    Node Type: \"Seq Scan\""),
        ("json", "{\"rows\": []}"),
        ("showplan text", "  |--Clustered Index Scan(OBJECT:([db].[dbo].[t].[pk]))"),
        ("empty", ""),
        ("broken showplan", "<ShowPlanXML><unclosed></ShowPlanXML>"),
        ("pg text without nodes", "Planning Time: 0.1 ms\nExecution Time: 0.2 ms"),
        ("culprit json from elsewhere", "{\"root\": {}, \"engine\": \"postgres\", \"total_cost\": 1}"),
    ] {
        out.push(said(dir, what, parse_plan(input)));
    }
    out.push(said(dir, "too large", parse_plan(&"x".repeat(80 * 1024 * 1024))));
    out.push(said(dir, "not text", plans::decode(&[0xC3, 0x28, 0xA0, 0xA1])));
    out.push(said(dir, "bad utf-16", plans::decode(&[0xFF, 0xFE, 0x00, 0xD8, 0x41, 0x00])));
    pin("errors-plans", &out.join("\n"));
}

#[tokio::test]
async fn refusals_say_what_they_said() {
    let home = home("refusals");
    let dir = home.0.as_path();
    let ws = Workspace::open_in(dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    ws.connections().add(connection("prod", "postgres://reader@db.invalid/shop", Environment::Production)).unwrap();
    ws.connections().add(connection("dev", "postgres://reader@db.invalid/shop", Environment::Development)).unwrap();
    let mut out = vec![
        // Connections.
        said(
            dir,
            "bad name",
            ws.connections().add(connection("bad name", "postgres://a@b/c", Environment::Development)),
        ),
        said(dir, "unknown", ws.connections().get("nope")),
        said(dir, "rename onto another", ws.connections().rename("dev", "prod")),
        said(dir, "remove unknown", ws.connections().remove("nope")),
        // Saved queries.
        said(dir, "saved unknown", ws.queries().get("nope")),
        said(dir, "delete unknown", ws.queries().delete("nope")),
    ];
    let save = |name: &str, sql: &str, previous: Option<&str>| SaveQuery {
        name: name.into(),
        sql: sql.into(),
        connection: None,
        description: None,
        previous_name: previous.map(str::to_string),
    };
    out.push(said(dir, "save no name", ws.queries().put(save(" ", "SELECT 1", None))));
    out.push(said(dir, "save no sql", ws.queries().put(save("a", " ", None))));
    ws.queries().put(save("a", "SELECT 1", None)).unwrap();
    ws.queries().put(save("b", "SELECT 2", None)).unwrap();
    out.push(said(dir, "save over another", ws.queries().put(save("a", "SELECT 3", Some("b")))));
    // Reports a connection doesn't have yet.
    let options = ExportOptions::default();
    out.push(said(
        dir,
        "export finding",
        ws.reports().export_finding("dev", Default::default(), "x", ExportFormat::Markdown, &options),
    ));
    out.push(said(dir, "export report", ws.reports().export_report("dev", ExportFormat::Html, &options)));
    out.push(said(dir, "verify", ws.verify("dev", Default::default()).await));
    out.push(said(dir, "dashboard", ws.execution().dashboard("dev", None, false).await));
    out.push(said(
        dir,
        "query plan",
        ws.execution()
            .query_plan("dev", culprit_workspace::QueryPlanRequest { query_id: "1", plan_id: None, report_id: None })
            .await,
    ));
    out.push(said(
        dir,
        "digest nothing",
        ws.reports().digest(culprit_workspace::DigestOptions {
            name: None,
            report: None,
            since: None,
            top: 5,
            top_queries: 5,
        }),
    ));
    out.push(said(
        dir,
        "digest unscanned",
        ws.reports().digest(culprit_workspace::DigestOptions {
            name: Some("dev"),
            report: None,
            since: None,
            top: 5,
            top_queries: 5,
        }),
    ));
    out.push(said(dir, "index advice", ws.reports().index_advice("dev", Default::default())));
    out.push(said(dir, "waits", ws.reports().waits("dev", Default::default())));
    out.push(said(
        dir,
        "drift",
        ws.drift(&ws.connections().select("dev").unwrap(), &ws.connections().select("prod").unwrap()),
    ));
    out.push(said(
        dir,
        "report at",
        ws.reports().index_advice("dev", culprit_workspace::ReportTarget::Exact("20260101T000000.000Z")),
    ));
    // Statements refused before connecting.
    out.push(said(dir, "unclosed", ws.execution().run("dev", "SELECT 'open", 10, false).await));
    out.push(said(dir, "two statements", ws.execution().run("dev", "SELECT 1; SELECT 2", 10, false).await));
    out.push(said(dir, "write on production", ws.execution().run("prod", "DELETE FROM orders", 10, false).await));
    out.push(said(
        dir,
        "locking read on production",
        ws.execution().run("prod", "SELECT * FROM orders FOR UPDATE", 10, false).await,
    ));
    out.push(said(dir, "read that writes", ws.execution().run_read("dev", "DELETE FROM orders", 10).await));
    out.push(said(
        dir,
        "analyze a write on production",
        ws.execution()
            .explain(&ws.connections().select("prod").unwrap(), "DELETE FROM orders", ExplainMode::Analyze, true)
            .await,
    ));
    out.push(said(
        dir,
        "with an index that isn't one",
        ws.require_local_saved_report("dev")
            .unwrap()
            .explain_hypothetical("SELECT 1", &["DROP TABLE orders".into()])
            .await,
    ));
    out.push(said(dir, "verify no index", ws.execution().verify_index("dev", "SELECT 1", &[]).await));
    let production = crate::session_actions::support::unbound_request("prod", SessionAction::Cancel);
    out.push(said(dir, "cancel on production", ws.execution().interrupt_session(&production).await));
    out.push(said(
        dir,
        "plan with no text",
        crate::fixture_admission::fixture_plan_file(
            &plan(),
            "t",
            ExportFormat::Native,
            &options,
            "2026-11-22 12:30 UTC",
        ),
    ));
    pin("errors-refusals", &out.join("\n"));
}

/// A plan read from a scan: Culprit's model, without the engine's own text.
fn plan() -> culprit_portable_roster::BuiltinPlan {
    let mut plan = parse_plan(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/plans/pg-analyze.txt")).unwrap(),
    )
    .unwrap();
    plan.edit_portable(|plan_fields| {
        plan_fields.raw = None;
        Ok(())
    })
    .unwrap();
    plan
}

#[test]
fn files_that_dont_read_say_what_they_said() {
    let home = home("files");
    let dir = home.0.as_path();
    let ws = Workspace::open_in(dir.join("home"), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    // A scan saved the way a scan saves it, beside its one-line summary.
    let reports = dir.join("reports");
    let report: culprit_core::Report = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/pg-demo.report.json")).unwrap(),
    )
    .unwrap();
    culprit_workspace::reports::save(&reports, &report).unwrap();
    let summary = reports.join("latest.json");
    // Pin the missing-snapshot error, independently of which other report fields are required.
    let mut missing_snapshot = serde_json::to_value(culprit_workspace::reports::display(&report)).unwrap();
    assert!(missing_snapshot.as_object_mut().unwrap().remove("snapshot").is_some());
    let other = write("other.json", &serde_json::to_string(&missing_snapshot).unwrap());
    let not_json = write("words.txt", "hello");
    let empty_log = write("app.log", "nothing to see here\n");
    let mut out = vec![
        said(dir, "summary", culprit_workspace::reports::load(&summary)),
        said(dir, "not a report", culprit_workspace::reports::load(&other)),
        said(dir, "summary as a snapshot", ws.reports().analyze_file(&summary)),
        said(dir, "not a report", ws.reports().analyze_file(&other)),
        said(dir, "not json", ws.reports().analyze_file(&not_json)),
        said(dir, "import unknown tool", ws.connections().scan_import_file(&not_json, None)),
        said(dir, "import bad json", import::read_file(ImportSource::Ads, &not_json, ws.roster())),
        said(dir, "import bad xml", import::read_file(ImportSource::Datagrip, &not_json, ws.roster())),
    ];
    // An application log with no statements in it.
    ws.connections().add(connection("dev", "postgres://reader@db.invalid/shop", Environment::Development)).unwrap();
    let log = said(dir, "log without statements", ws.connections().set_query_log("dev", Some(&empty_log)));
    out.push(log);
    // What an import says of the connections it skips, plus direct import_connections refusals.
    let ads = write(
        "settings.json",
        r#"{"datasource.connections": [
            {"options": {"server": "10.0.0.5\\REPORTING", "database": "reports", "authenticationType": "Integrated"},
             "providerName": "MSSQL"},
            {"options": {"server": "sql.internal.example", "database": "shop", "authenticationType": "AzureMFA"},
             "providerName": "MSSQL"}
        ]}"#,
    );
    let scan = import::read_file(ImportSource::Ads, &ads, ws.roster()).unwrap();
    assert!(scan.candidates.is_empty(), "Integrated and non-Azure Entra must not coerce to candidates");
    assert_eq!(scan.skipped.len(), 2);
    for s in &scan.skipped {
        out.push(format!("import skipped {}: {}", s.alias, s.message));
    }
    let make_mssql = |alias: &str, host: &str, database: &str, auth: AuthKind| ImportCandidate {
        alias: alias.into(),
        source: ImportSource::Ads,
        origin: alias.into(),
        file: "settings.json".into(),
        engine: culprit_portable_roster::engine_ids::MSSQL,
        environment: Environment::Development,
        host: host.into(),
        port: None,
        database: Some(database.into()),
        user: None,
        auth,
        options: Default::default(),
        options_not_imported: Vec::new(),
        unnamed_options_not_imported: 0,
        note: None,
        saved_as: None,
        review: None,
        candidate_id: None,
    };
    let hostless = make_mssql("10.0.0.5-reports", " ", "reports", AuthKind::PASSWORD);
    let entra = make_mssql("sql.internal.example-shop", "sql.internal.example", "shop", AuthKind::ENTRA);
    out.push(said(dir, "import without a host", ws.connections().save_imports(&[hostless])));
    out.push(said(dir, "import entra elsewhere", ws.connections().save_imports(&[entra])));
    pin("errors-files", &out.join("\n"));
}

#[test]
fn engines_that_differ_cant_drift() {
    let read = |name: &str| -> culprit_core::Report {
        serde_json::from_str(
            &std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap(),
        )
        .unwrap()
    };
    let (a, b) = (read("pg-demo.report.json"), read("mysql-demo.report.json"));
    let error = culprit_workspace::drift_reports_in(&a, &b, crate::fixture_admission::fixture_roster()).unwrap_err();
    assert_eq!(
        error.message,
        "'pg-demo' is PostgreSQL and 'mysql-demo' is MySQL; drift compares databases of the same engine"
    );
}
