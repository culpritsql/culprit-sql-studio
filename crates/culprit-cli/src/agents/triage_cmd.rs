//! Autonomous warehouse triage and `lint-sql` safety gate (`culprit agent triage-warehouse`).

use crate::output::{Format, Out};
use crate::report_target::shell_word;
use clap::Args;
use culprit_model::{
    Severity,
    error::{Error, Result},
    format, t,
};
use culprit_protocol::{
    PublishedResourceWindow, WarehouseFleetFilter, WarehouseFleetRequest, WarehouseWindowQuery, WarehouseWindowView,
};
use culprit_workspace::{WarehouseFleetReader, WarehouseIncidentReader, Workspace, evidence::EvidenceConfig};
use serde::Serialize;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;

const EXIT_LINT_BLOCKED: u8 = 3;
/// The command ran but could not give the answer it is for, as a partial collection does.
const EXIT_NOT_CHECKED: u8 = 2;

#[derive(Args)]
pub struct TriageWarehouseArgs {
    #[arg(long, value_name = "FILE", help = culprit_model::t!("agent.triage.warehouse_config"))]
    pub warehouse_evidence: PathBuf,
    #[arg(long, value_name = "NAME", help = culprit_model::t!("agent.triage.resource"))]
    pub resource: Option<String>,
    #[arg(long, value_name = "ENV", help = culprit_model::t!("agent.triage.environment"))]
    pub environment: Option<String>,
    #[arg(long, value_parser = crate::parse_window_arg, default_value = "24h", help = culprit_model::t!("agent.triage.window"))]
    pub window: u32,
    #[arg(long, value_name = "FILE", help = culprit_model::t!("agent.triage.report"))]
    pub report: Option<PathBuf>,
    #[arg(long, value_name = "FILE", help = culprit_model::t!("agent.triage.proposed_sql"))]
    pub proposed_sql: Option<PathBuf>,
    #[arg(long, value_parser = crate::arguments::severities(), default_value = "high", help = culprit_model::t!("agent.triage.fail_on"))]
    pub fail_on: Severity,
}

#[derive(Clone, Debug, Serialize)]
pub struct TriageFindingBrief {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub summary: String,
    pub source_locations: Vec<String>,
    pub fix_sql: Option<String>,
    pub verify_command: String,
}

/// SQL passes only when it was checked. The reason says what was missing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "reason", rename_all = "kebab-case")]
pub enum TriageGateStatus {
    Passed,
    Blocked,
    NotChecked(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct TriageLintGate {
    #[serde(flatten)]
    pub status: TriageGateStatus,
    pub threshold: Severity,
    pub findings_count: usize,
    pub blocking_titles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WarehouseTriageReport {
    pub resource_alias: String,
    pub database_name: String,
    pub engine: culprit_model::EngineId,
    pub window: PublishedResourceWindow,
    pub active_incidents: u32,
    /// The open incidents of the server on which the database runs, in one sentence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_the_server: Option<String>,
    /// What the list of databases says about itself, if it couldn't read everything.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
    pub high_findings: u32,
    pub recent_changes: u32,
    pub recent_regressions: u32,
    pub findings: Vec<TriageFindingBrief>,
    pub lint_gate: TriageLintGate,
    pub pr_markdown: String,
}

/// Extract Marginalia / SqlCommenter `file='...'` or `line='...'` or `file:line` comment provenance tags
/// using the engine's SQL lexer so comment-shaped text inside string literals or quoted identifiers is ignored (`D1`).
pub fn extract_source_locations(sql: &str, grammar: &culprit_model::GrammarProfile) -> Vec<String> {
    culprit_model::sql::extract_source_locations(sql, grammar)
}

pub struct TriageEvaluationInput<'a> {
    pub alias: &'a str,
    pub database_name: &'a str,
    pub engine: culprit_model::Engine,
    pub window: PublishedResourceWindow,
    pub active_incidents: u32,
    pub at_the_server: Option<String>,
    pub limitations: Vec<String>,
    pub high_findings: u32,
    pub recent_changes: u32,
    pub recent_regressions: u32,
    pub findings: Vec<(culprit_core::Finding, Option<String>)>,
    pub snapshot: culprit_core::ResolvedSnapshot<'a>,
    pub proposed_sql: Option<&'a str>,
    pub fail_on: Severity,
}

pub fn evaluate_triage_brief(input: TriageEvaluationInput<'_>) -> Result<WarehouseTriageReport> {
    let TriageEvaluationInput {
        alias,
        database_name,
        engine,
        window,
        active_incidents,
        at_the_server,
        limitations,
        high_findings,
        recent_changes,
        recent_regressions,
        findings,
        snapshot,
        proposed_sql,
        fail_on,
    } = input;
    let mut briefs = Vec::new();
    let mut sql_candidates = Vec::new();

    if let Some(custom_sql) = proposed_sql {
        sql_candidates.push(custom_sql.to_string());
    }

    for (finding, raw_query) in findings {
        if !finding.is_actionable() {
            continue;
        }
        let source_locations =
            raw_query.as_deref().map(|sql| extract_source_locations(sql, engine.grammar())).unwrap_or_default();
        let fix = finding.fix.as_ref().and_then(|fix| fix.sql.as_ref());
        if proposed_sql.is_none()
            && let Some(sql) = fix
        {
            sql_candidates
                .push(culprit_model::AdvicePresentation::granted_for(snapshot.engine()).present_suggested(sql)?);
        }
        let fix_sql = fix
            .map(|sql| culprit_model::AdvicePresentation::redacted_for(snapshot.engine()).present_suggested(sql))
            .transpose()?;
        let verify_command = format!("culprit verify {} {}", shell_word(alias), shell_word(&finding.id));
        let finding = finding.base;
        briefs.push(TriageFindingBrief {
            id: finding.id.into_string(),
            severity: finding.severity,
            title: finding.title,
            summary: finding.summary,
            source_locations,
            fix_sql,
            verify_command,
        });
    }

    // A file with only comments holds nothing to check.
    let grammar = snapshot.engine().grammar();
    sql_candidates.retain(|sql| !culprit_model::sql::statement_spans(sql, grammar).iter().all(Vec::is_empty));
    let mut lint_findings = Vec::new();
    for candidate in &sql_candidates {
        lint_findings.extend(culprit_workspace::lint_sql_in(&snapshot, candidate)?);
    }
    let blocking_titles: Vec<String> =
        lint_findings.iter().filter(|f| f.severity >= fail_on).map(|f| f.title.clone()).collect();
    let status = if !blocking_titles.is_empty() {
        TriageGateStatus::Blocked
    } else if sql_candidates.is_empty() {
        TriageGateStatus::NotChecked(t!("agent.triage.no_sql"))
    } else if snapshot.wire().tables.is_empty() {
        // The rules look each table up and say nothing about one they can't find.
        TriageGateStatus::NotChecked(t!("agent.triage.no_tables"))
    } else {
        TriageGateStatus::Passed
    };
    let lint_gate = TriageLintGate { status, threshold: fail_on, findings_count: lint_findings.len(), blocking_titles };

    let mut report = WarehouseTriageReport {
        resource_alias: alias.into(),
        database_name: database_name.into(),
        engine: engine.id(),
        window,
        active_incidents,
        at_the_server,
        limitations,
        high_findings,
        recent_changes,
        recent_regressions,
        findings: briefs,
        lint_gate,
        pr_markdown: String::new(),
    };
    report.pr_markdown = render_pr_markdown(&report, engine, proposed_sql);
    Ok(report)
}

fn render_pr_markdown(
    report: &WarehouseTriageReport,
    engine: culprit_model::Engine,
    proposed_sql: Option<&str>,
) -> String {
    let (window, gate) = (&report.window, &report.lint_gate);
    let mut lines = vec![
        format!("## Culprit Warehouse Triage: `{}` ({})", report.resource_alias, engine.label()),
        String::new(),
        format!("- **Database:** `{}`", report.database_name),
        format!("- **Evaluated window:** `{}` → `{}`", window.from, window.until),
        format!(
            "- **Migration `lint-sql` gate (`>= {:?}`):** {}",
            gate.threshold,
            match &gate.status {
                TriageGateStatus::Passed => "PASSED".to_string(),
                TriageGateStatus::Blocked => "BLOCKED".to_string(),
                TriageGateStatus::NotChecked(reason) => format!("NOT CHECKED. {reason}"),
            }
        ),
    ];
    lines.extend(report.at_the_server.iter().chain(&report.limitations).map(|says| format!("- {says}")));
    lines.push(String::new());
    for f in &report.findings {
        lines.push(format!("### `{}` — {}", f.id, f.title));
        lines.push(f.summary.clone());
        if !f.source_locations.is_empty() {
            lines.push(format!("- **Source provenance:** `{}`", f.source_locations.join("`, `")));
        }
        if let Some(sql) = &f.fix_sql {
            lines.push(format!("```sql\n{sql}\n```"));
        }
        lines.push(format!("- **Post-deploy verification:** `{}`", f.verify_command));
        lines.push(String::new());
    }
    if let Some(sql) = proposed_sql {
        let redacted = culprit_model::sql::redact_sql_for_grammar(sql, engine.grammar());
        lines.push("### Proposed Migration SQL".into());
        lines.push(format!("```sql\n{redacted}\n```"));
        lines.push(String::new());
    }
    if !gate.blocking_titles.is_empty() {
        lines.push("### Blocked DDL Hazards (`culprit lint-sql`)".into());
        for hazard in &gate.blocking_titles {
            lines.push(format!("- {hazard}"));
        }
    }
    lines.join("\n")
}

fn load_or_empty_snapshot(
    ws: &Workspace,
    path: Option<&Path>,
    engine: &culprit_model::EngineId,
    db: &str,
    format: Format,
) -> Result<culprit_core::SnapshotDraft> {
    if matches!(format, Format::Sarif) {
        if let Some(path) = path {
            culprit_workspace::reports::validate_analysis_file(path)?;
        }
        return Err(Error::invalid(t!("cli.no_sarif")));
    }
    if let Some(p) = path {
        return Ok(ws.reports().analyze_file(p)?.snapshot);
    }
    let engine = ws.roster().require(engine)?;
    Ok(culprit_core::SnapshotDraft {
        observations: Vec::new(),
        format: culprit_core::SNAPSHOT_FORMAT,
        id: "offline-triage".into(),
        connection: db.into(),
        environment: culprit_model::Environment::Production,
        taken_at: chrono::Utc::now().to_rfc3339(),
        duration_ms: 0.0,
        server: culprit_model::ServerInfo {
            engine: engine.id(),
            product: engine.label().into(),
            version: String::new(),
            edition: None,
            cloud: None,
            platform: None,
            database: db.into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: Vec::new(),
            missing: Vec::new(),
        },
        runtime_populations: None,
        workload: None,
        tables: Vec::new(),
        indexes: Vec::new(),
        columns: Vec::new(),
        foreign_keys: Vec::new(),
        missing_indexes: Vec::new(),
        statistics: Vec::new(),
        waits: Vec::new(),
        resources: Vec::new(),
        settings: Vec::new(),
        notes: Vec::new(),
        pressure: None,
        options: None,
        query_families: Vec::new(),
        native: None,
        deadlocks: None,
        constraints: Vec::new(),
        histograms: None,
        evictions_before: None,
        sizes_before: None,
        sources: Vec::new(),
        closed: Vec::new(),
        identity: None,
    })
}

pub async fn run(ws: &Workspace, args: TriageWarehouseArgs, out: &Out) -> Result<u8> {
    let config = EvidenceConfig::from_file(&args.warehouse_evidence)?;
    let service = culprit_workspace::evidence::builtin_runtime(ws.shared_roster()).evidence(&config)?;
    let now = chrono::Utc::now();
    let window = PublishedResourceWindow {
        from: (now - chrono::Duration::minutes(i64::from(args.window))).to_rfc3339(),
        until: now.to_rfc3339(),
    };
    let as_of = now.to_rfc3339();
    let cancellation = CancellationToken::new();

    let proposed_text = match &args.proposed_sql {
        Some(path) => Some(crate::input::sql(path).map_err(|_| Error::invalid(t!("agent.triage.invalid_sql_file")))?),
        None => None,
    };

    let fleet_req = WarehouseFleetRequest {
        as_of: as_of.clone(),
        window: Some(window.clone()),
        filter: WarehouseFleetFilter {
            environment: args.environment.clone(),
            attention_only: args.resource.is_none(),
            ..Default::default()
        },
        ..Default::default()
    };
    let fleet_report = crate::collection_shutdown::run(
        &cancellation,
        WarehouseFleetReader::fleet(&service, &fleet_req, &cancellation),
    )
    .await?;
    let limitations = if fleet_report.discovery_complete { vec![] } else { fleet_report.qualifications.clone() };
    let selected = fleet_report
        .rows
        .iter()
        .find(|row| match &args.resource {
            Some(target) => row.connection_alias.as_deref() == Some(target.as_str()) || &row.database_name == target,
            None => row.needs_attention(),
        })
        .ok_or_else(|| {
            let error = Error::not_found(t!("agent.triage.nothing_needs_attention"));
            if limitations.is_empty() { error } else { error.with_hint(limitations.join(" ")) }
        })?;

    let win_req = WarehouseWindowQuery {
        resource: selected.selector.clone(),
        window: window.clone(),
        as_of,
        view: WarehouseWindowView::PublishedAnswers,
        page_rows: 4,
        after: None,
    };
    let win_report = crate::collection_shutdown::run(
        &cancellation,
        WarehouseIncidentReader::window(&service, &win_req, &cancellation),
    )
    .await?;

    let mut extracted = Vec::new();
    for analysis in &win_report.published {
        for published_finding in &analysis.findings {
            let sql = published_finding.finding.case.first_whole_sql().map(str::to_owned);
            extracted.push((published_finding.finding.finding.clone(), sql));
        }
    }

    let alias = selected.connection_alias.as_deref().unwrap_or(&selected.database_name);
    let snapshot =
        load_or_empty_snapshot(ws, args.report.as_deref(), &selected.engine, &selected.database_name, out.format())?;
    let triage = evaluate_triage_brief(TriageEvaluationInput {
        alias,
        database_name: &selected.database_name,
        engine: ws.roster().require(&selected.engine)?,
        window,
        active_incidents: selected.active_incidents,
        at_the_server: selected.at_the_server.clone(),
        limitations: limitations.clone(),
        high_findings: selected.high_findings,
        recent_changes: selected.recent_changes,
        recent_regressions: selected.recent_regressions,
        findings: extracted,
        snapshot: culprit_workspace::resolve_snapshot(&snapshot, ws.roster())?,
        proposed_sql: proposed_text.as_deref(),
        fail_on: args.fail_on,
    })?;

    match out.format() {
        Format::Json => out.value(&serde_json::to_value(&triage).map_err(|e| Error::internal(e.to_string()))?),
        Format::Md | Format::Text => out.line(format_args!("{}", triage.pr_markdown)),
        Format::Sarif => return Err(Error::invalid(t!("cli.no_sarif"))),
    }
    Ok(finish(&triage.lint_gate))
}

/// Say on stderr why the gate didn't pass, and answer with its exit code.
fn finish(gate: &TriageLintGate) -> u8 {
    match &gate.status {
        TriageGateStatus::Passed => 0,
        TriageGateStatus::Blocked => {
            eprintln!("{}", t!("agent.triage.lint_blocked", count = format::count(gate.blocking_titles.len() as f64)));
            EXIT_LINT_BLOCKED
        }
        TriageGateStatus::NotChecked(reason) => {
            eprintln!("{reason}");
            EXIT_NOT_CHECKED
        }
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::{Severity, t};
    use culprit_protocol::PublishedResourceWindow;

    use super::*;

    #[test]
    fn triage_format_precedes_resolution_of_the_selected_engine() {
        use std::sync::Arc;

        let ws = Workspace::open_in(
            std::env::temp_dir().join("culprit-triage-format"),
            Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()),
        );
        let refused =
            load_or_empty_snapshot(&ws, None, &culprit_portable_roster::engine_ids::POSTGRES, "shop", Format::Sarif)
                .unwrap_err();
        assert_eq!(refused.message, t!("cli.no_sarif"));
        assert!(refused.hint.is_none());
        let unavailable = ws.paths().data.join("missing.json");
        let error = load_or_empty_snapshot(
            &ws,
            Some(&unavailable),
            &culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            Format::Sarif,
        )
        .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
    }

    #[test]
    fn triage_brief_extracts_sqlcommenter_locations_and_blocks_unsafe_offline_ddl() {
        let roster = culprit_portable_roster::builtin_roster();
        let pg_grammar = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar();
        let sql_with_tag = "/*application='orders',file='app/repositories/order_repo.rs',line='142'*/ SELECT '/* file=fake.rb:1 */' FROM orders WHERE customer_id = 42";
        assert_eq!(extract_source_locations(sql_with_tag, pg_grammar), vec!["app/repositories/order_repo.rs:142"]);
        assert!(extract_source_locations("SELECT '/* file=fake.rb,line=1 */'", pg_grammar).is_empty());

        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pg-demo.report.json");
        let dir = std::env::temp_dir().join(format!("culprit-triage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ws = Workspace::open_in(&dir, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let report = ws.reports().analyze_file(&fixture).unwrap();
        let table = &report.snapshot.tables[0].name;
        let window =
            PublishedResourceWindow { from: "2026-11-25T11:00:00Z".into(), until: "2026-11-25T12:00:00Z".into() };

        // 1. Unsafe non-concurrent index build on a populated Postgres table is BLOCKED by lint-sql!
        let unsafe_ddl = format!("CREATE INDEX ix_unsafe_triage ON {table} (id);");
        let blocked = evaluate_triage_brief(TriageEvaluationInput {
            alias: "orders-prod",
            database_name: "orders",
            engine: ws.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
            window: window.clone(),
            active_incidents: 0,
            at_the_server: Some("Open on its server pool-1: Memory is full.".into()),
            limitations: vec!["Some open incidents may be missing here.".into()],
            high_findings: 1,
            recent_changes: 2,
            recent_regressions: 1,
            findings: vec![(report.findings[0].clone(), Some(sql_with_tag.into()))],
            snapshot: culprit_workspace::resolve_snapshot(&report.snapshot, ws.roster()).unwrap(),
            proposed_sql: Some(&unsafe_ddl),
            fail_on: Severity::High,
        })
        .unwrap();
        assert_eq!(finish(&blocked.lint_gate), 3);
        assert!(blocked.pr_markdown.contains("BLOCKED"));
        let notes = "\n- Open on its server pool-1: Memory is full.\n- Some open incidents may be missing here.\n\n";
        assert!(blocked.pr_markdown.contains(notes));
        assert_eq!((blocked.recent_changes, blocked.recent_regressions), (2, 1));
        assert!(!blocked.lint_gate.blocking_titles.is_empty());
        assert!(blocked.pr_markdown.contains("app/repositories/order_repo.rs:142"));
        let verify = crate::printed_commands::shell_words(&blocked.findings[0].verify_command).unwrap();
        let verify = <crate::Cli as clap::Parser>::try_parse_from(verify).unwrap().command;
        let crate::Command::Verify(verify) = verify else { panic!("not the verify command") };
        assert_eq!((verify.connection.as_str(), verify.ids), ("orders-prod", vec![report.findings[0].id.to_string()]));
        assert!(blocked.pr_markdown.contains(&blocked.findings[0].verify_command));

        // 2. Safe CONCURRENTLY index build passes the deterministic lint-sql gate!
        let safe_ddl = format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_safe_triage ON {table} (id);");
        let passed = evaluate_triage_brief(TriageEvaluationInput {
            alias: "orders-prod",
            database_name: "orders",
            engine: ws.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
            window,
            active_incidents: 0,
            at_the_server: None,
            limitations: vec![],
            high_findings: 1,
            recent_changes: 1,
            recent_regressions: 0,
            findings: vec![(report.findings[0].clone(), Some(sql_with_tag.into()))],
            snapshot: culprit_workspace::resolve_snapshot(&report.snapshot, ws.roster()).unwrap(),
            proposed_sql: Some(&safe_ddl),
            fail_on: Severity::High,
        })
        .unwrap();
        assert_eq!(finish(&passed.lint_gate), 0);
        assert!(passed.pr_markdown.contains("PASSED"));
        assert!(!passed.pr_markdown.contains("server"), "{}", passed.pr_markdown);
        assert_eq!(serde_json::to_value(&passed.lint_gate).unwrap()["status"], "passed");
        assert_eq!((passed.recent_changes, passed.recent_regressions), (1, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sql_that_was_not_checked_does_not_read_as_passed() {
        let home = tempfile::tempdir().unwrap();
        let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let postgres = culprit_portable_roster::engine_ids::POSTGRES;
        let report = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pg-demo.report.json");
        let unsafe_sql = "CREATE INDEX ix_unsafe ON orders (id);";
        let comment = "-- nothing to migrate";
        for (report, sql) in [
            (None, Some(unsafe_sql)),
            (Some(report.as_path()), None),
            (Some(report.as_path()), Some(comment)),
            (None, None),
        ] {
            let snapshot = load_or_empty_snapshot(&ws, report, &postgres, "shop", Format::Md).unwrap();
            let brief = evaluate_triage_brief(TriageEvaluationInput {
                alias: "orders-prod",
                database_name: "orders",
                engine: ws.roster().require(&postgres).unwrap(),
                window: PublishedResourceWindow {
                    from: "2026-11-25T11:00:00Z".into(),
                    until: "2026-11-25T12:00:00Z".into(),
                },
                active_incidents: 0,
                at_the_server: None,
                limitations: vec![],
                high_findings: 0,
                recent_changes: 0,
                recent_regressions: 0,
                findings: vec![],
                snapshot: culprit_workspace::resolve_snapshot(&snapshot, ws.roster()).unwrap(),
                proposed_sql: sql,
                fail_on: Severity::High,
            })
            .unwrap();
            assert!(!brief.pr_markdown.contains("PASSED"), "report {report:?}, SQL {sql:?}:\n{}", brief.pr_markdown);
            assert!(brief.pr_markdown.contains("NOT CHECKED. "));
            assert_eq!(finish(&brief.lint_gate), 2);
            assert_eq!(serde_json::to_value(&brief.lint_gate).unwrap()["status"], "not-checked");
        }
    }
}
