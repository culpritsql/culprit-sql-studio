mod diff;
pub(crate) mod disclosure;
pub(crate) mod sarif;
#[cfg(test)]
mod section_tests;
#[cfg(test)]
mod tests;
mod views;

use std::io::{IsTerminal, Write};
use std::path::Path;

use clap::ValueEnum;
use culprit_core::{
    AuthKind, CheckInfo, Environment, Error, Finding, LockedCheck, QueryStat, Report, ResolvedEngine, ResolvedServer,
    ServerInfo, SessionActionOutcome, Severity,
    error::{ErrorDiagnostic, FailureClass, HttpFailure, StorageCode},
    format, t,
};
use culprit_model::disclosure::SqlDisclosure;
use culprit_workspace::{
    ConnectionInfo, DiscoveredDatabase, ImportCandidate, SkippedImport, presentation::sections::ReportSections,
};
use serde_json::{Value, json};

use culprit_core::analysis::QueryOrder;

pub(crate) fn error_fields(mut fields: Value, error: &Error) -> Value {
    if let Some(diagnostic) = error.diagnostic() {
        if let Some(locator) = diagnostic.locator() {
            fields["locator"] = json!(locator);
        }
        if let Some(class) = diagnostic.class {
            fields["class"] = json!(class);
        }
    }
    fields
}

pub(crate) fn diagnostic_lines(diagnostic: Option<&ErrorDiagnostic>) -> impl Iterator<Item = String> {
    let locator = diagnostic.and_then(|diagnostic| diagnostic.locator());
    let class = diagnostic.and_then(|diagnostic| diagnostic.class);
    let retry = match class {
        Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds })) => retry_after_seconds,
        _ => None,
    };
    [
        locator.map(|locator| t!("cli.error.locator", locator = locator)),
        class.map(|class| t!("cli.error.class", class = class.label())),
        class.and_then(FailureClass::storage_code).map(|code| {
            let number = code.number().to_string();
            match code {
                StorageCode::Os(_) => t!("cli.error.os_code", code = number),
                StorageCode::Native(native) => {
                    culprit_model::i18n::t(native.diagnostic_key(), &[("code", number.into())])
                }
            }
        }),
        retry.map(|seconds| t!("cli.error.retry_after", delay = format::duration(f64::from(seconds) * 1_000.0))),
    ]
    .into_iter()
    .flatten()
}

/// "just now", "7 min ago", "2 h 5 min ago": how long ago a scan was taken, as the app says it.
pub(crate) fn age(taken_at: &str) -> Option<String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs_f64();
    let seconds = (now - format::epoch_seconds(taken_at)?).max(0.0);
    Some(if seconds < 60.0 {
        t!("cli.age.just_now")
    } else {
        t!("cli.age.ago", duration = format::duration(seconds * 1000.0))
    })
}

/// "production", "staging", "development", "local": an environment as a word in a line.
pub(crate) fn environment_word(environment: Environment) -> String {
    t!("cli.environment", environment = format!("{environment:?}").to_lowercase())
}

/// "Estimated plan": a plan's kind as a label.
pub(crate) fn plan_kind(kind: culprit_core::PlanKind) -> String {
    match kind {
        culprit_core::PlanKind::Compiled => t!("common.plan_kind.compiled"),
        culprit_core::PlanKind::Estimated => t!("common.plan_kind.estimated"),
        culprit_core::PlanKind::Generic => t!("common.plan_kind.generic"),
        culprit_core::PlanKind::Actual => t!("common.plan_kind.actual"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Json,
    #[value(alias = "markdown")]
    Md,
    Sarif,
}

const REPORT_JSON_VERSION: u32 = 1;

#[derive(serde::Serialize)]
struct ReportJson<'a, T> {
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<&'a Path>,
    #[serde(flatten)]
    report: T,
}

fn published_report_json(
    source: &culprit_core::ResolvedReport<'_>,
    report: &Report,
    path: Option<&Path>,
) -> culprit_core::Result<Value> {
    let owner = source.snapshot();
    culprit_model::present_json_for_engine(
        &report_json(report, path),
        owner.engine(),
        owner.roster(),
        culprit_model::AdviceDisclosure::Redacted,
    )
}

fn report_json<'a>(report: &'a Report, report_path: Option<&'a Path>) -> impl serde::Serialize + 'a {
    ReportJson { schema_version: REPORT_JSON_VERSION, report_path, report: culprit_workspace::reports::display(report) }
}

#[derive(Clone, Copy)]
pub struct Out {
    pub(super) format: Format,
    color: bool,
}

pub(super) struct Style(&'static str);

pub(super) const BOLD: Style = Style("1");
pub(super) const DIM: Style = Style("2");
pub(super) const RED: Style = Style("31");
pub(super) const YELLOW: Style = Style("33");
pub(super) const BLUE: Style = Style("34");
pub(super) const GREEN: Style = Style("32");

impl Out {
    pub fn new(format: Format) -> Out {
        let color = format == Format::Text && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Out { format, color }
    }

    pub(super) fn paint(&self, style: Style, text: &str) -> String {
        if !self.color {
            return text.to_string();
        }
        format!("\x1b[{}m{text}\x1b[0m", style.0)
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// Print a value as JSON (for commands whose output is already the right shape).
    pub fn value(&self, value: &Value) {
        self.json(value)
    }

    pub fn session_signal(&self, session: &str, outcome: SessionActionOutcome) {
        let message = t!("cli.live.signal_sent", session = session);
        if self.format == Format::Json {
            self.json(&json!({"ok": true, "session": session, "outcome": outcome, "message": message}));
        } else {
            self.done(&message);
        }
    }

    /// Text styled for a terminal (plain when piped or NO_COLOR is set).
    pub fn bold(&self, text: &str) -> String {
        self.paint(BOLD, text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint(DIM, text)
    }

    pub fn red(&self, text: &str) -> String {
        self.paint(RED, text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.paint(YELLOW, text)
    }

    pub fn green(&self, text: &str) -> String {
        self.paint(GREEN, text)
    }

    pub fn blue(&self, text: &str) -> String {
        self.paint(BLUE, text)
    }

    pub(super) fn json(&self, value: &impl serde::Serialize) {
        let mut stdout = std::io::stdout().lock();
        let _ = serde_json::to_writer_pretty(&mut stdout, value);
        let _ = writeln!(stdout);
    }

    pub fn progress(&self, message: &str) {
        if self.format == Format::Text && std::io::stderr().is_terminal() {
            eprintln!("{}", self.paint(DIM, message));
        }
    }

    pub fn done(&self, message: &str) {
        self.done_with_warnings(message, &[]);
    }

    pub fn warning(&self, message: &str) {
        if matches!(self.format, Format::Text | Format::Md) {
            let _ = writeln!(std::io::stderr(), "{message}");
        }
    }

    pub fn done_with_warnings(&self, message: &str, warnings: &[String]) {
        match self.format {
            Format::Json => self.json_with_warnings(json!({ "ok": true, "message": message }), warnings),
            _ => println!("{message}"),
        }
    }

    fn json_with_warnings(&self, mut body: Value, warnings: &[String]) {
        if !warnings.is_empty() {
            body["warnings"] = json!(warnings);
        }
        self.json(&body);
    }

    pub fn error(&self, error: &Error) {
        self.write_error(&mut std::io::stderr().lock(), error, false);
    }

    pub fn operation_error(&self, error: &Error) {
        self.write_error(&mut std::io::stderr().lock(), error, true);
    }

    fn write_error(&self, stderr: &mut impl Write, error: &Error, immediate_operation: bool) {
        if self.format == Format::Json {
            let body = json!({ "error": error_fields(json!(error), error) });
            if serde_json::to_writer_pretty(&mut *stderr, &body).is_ok() {
                let _ = writeln!(stderr);
            }
            return;
        }
        let _ = writeln!(stderr, "{} {}", self.paint(RED, &t!("cli.error")), error.message);
        if let Some(hint) = &error.hint {
            let _ = writeln!(stderr, "{} {hint}", self.paint(DIM, &t!("cli.hint")));
        }
        for line in diagnostic_lines(error.diagnostic()) {
            let _ = writeln!(stderr, "{line}");
        }
        if immediate_operation && let Some(detail) = culprit_core::error::local_operation_error_detail(error) {
            let detail: String = detail.chars().filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t')).collect();
            let _ = writeln!(stderr, "{detail}");
        }
    }

    pub(super) fn severity_mark(&self, s: Severity) -> String {
        match s {
            Severity::High => self.paint(RED, "●"),
            Severity::Medium => self.paint(YELLOW, "●"),
            Severity::Low => self.paint(BLUE, "●"),
        }
    }

    pub fn connections(&self, list: &[(&ConnectionInfo, ResolvedEngine)]) {
        if self.format == Format::Json {
            let rows: Vec<_> = list.iter().map(|(connection, _)| connection).collect();
            return self.json(&json!(rows));
        }
        if list.is_empty() {
            println!(
                "{} {}\n  culprit conn add <name> --url '<connection string>' --env development",
                t!("cli.connections.none"),
                t!("cli.connections.add_one")
            );
            return;
        }
        for &(c, owner) in list {
            let env = environment_word(c.environment);
            let last = c
                .last_report
                .as_ref()
                .map(|r| {
                    let when = age(&r.taken_at).unwrap_or_else(|| r.taken_at.clone());
                    let n = r.opportunities;
                    t!("cli.connections.scanned", n = n, count = n.to_string(), when = when)
                })
                .unwrap_or_else(|| t!("cli.connections.never_scanned"));
            println!(
                "{}  {:<11}  {}  {}",
                self.paint(BOLD, &format!("{:<20}", c.name)),
                engine_name(c, owner),
                self.paint(DIM, &format!("{:<12}", env)),
                self.paint(DIM, &format!("{}  ·  {last}", c.display))
            );
        }
    }

    /// `server`: what the connection test found, so a MariaDB server is named as itself.
    pub fn connection_added(
        &self,
        info: &ConnectionInfo,
        owner: ResolvedEngine,
        server: Option<ResolvedServer<'_>>,
        acquisition: Option<&culprit_core::ProviderAcquisitionReport>,
        warnings: &[String],
    ) {
        if self.format == Format::Json {
            return self.json_with_warnings(json!({"connection":info,"provider_acquisition":acquisition}), warnings);
        }
        let engine = server.as_ref().map(ResolvedServer::name).unwrap_or_else(|| engine_name(info, owner));
        let name = self.paint(BOLD, &info.name);
        println!("{}", t!("cli.connections.saved", name = name, engine = engine, display = &info.display));
        if let Some(log) = &info.query_log {
            println!("{}", t!("cli.connections.query_log", log = log, name = &info.name));
        } else if let Some(key) = owner.spec().connection.display.external_history_hint {
            let hint = culprit_model::i18n::t(key, &[("name", info.name.as_str().into())]);
            println!("{} {hint}", t!("cli.connections.no_query_log"));
        }
        println!("{}", t!("cli.next", command = format!("culprit scan {}", info.name)));
    }

    pub fn connection_renamed(&self, old: &str, info: &ConnectionInfo) {
        if self.format == Format::Json {
            return self.json(&json!(info));
        }
        println!("{}", t!("cli.connections.renamed", old = old, new = self.paint(BOLD, &info.name)));
    }

    pub fn discovered(
        &self,
        found: &[(&DiscoveredDatabase, ResolvedEngine)],
        saved: &[ConnectionInfo],
        has_more: bool,
        warnings: &[String],
    ) {
        if self.format == Format::Json {
            let rows: Vec<_> = found.iter().map(|(database, _)| database).collect();
            return self
                .json(&json!({ "databases": rows, "saved": saved, "has_more": has_more, "warnings": warnings }));
        }
        for warning in warnings {
            println!("{warning}");
        }
        if has_more {
            let n = found.len();
            println!("{} {}", t!("cli.discover.showing", n = n, count = n.to_string()), t!("cli.discover.refine"));
        }
        if found.is_empty() {
            if has_more {
                println!("{} {}", t!("cli.discover.incomplete_none"), t!("cli.discover.narrow"));
            } else {
                println!("{} {}", t!("cli.discover.none"), t!("cli.discover.try_another"));
            }
            return;
        }
        for &(d, owner) in found {
            let env = environment_word(d.environment);
            let auth = match d.auth.as_str() {
                "entra" => t!("cli.auth.entra"),
                "aws-iam" => t!("cli.auth.aws_iam"),
                "password" => t!("cli.auth.password"),
                "none" => t!("cli.auth.none"),
                other => other.to_owned(),
            };
            let status = match (&d.saved_as, saved.iter().any(|s| s.name == d.alias)) {
                (Some(name), _) => self.paint(DIM, &t!("cli.saved_as", name = name)),
                (None, true) => self.paint(GREEN, &t!("cli.saved")),
                (None, false) => String::new(),
            };
            println!(
                "{}  {}  {:<10}  {}/{} ({}, {})  {}",
                self.paint(BOLD, &format!("{:<28}", d.alias)),
                self.paint(DIM, &format!("{:<11}", env)),
                owner.label(),
                d.server,
                if d.database.is_empty() { "—" } else { &d.database },
                d.location,
                auth,
                status
            );
        }
        if !has_more && warnings.is_empty() && saved.is_empty() && found.iter().any(|(d, _)| d.saved_as.is_none()) {
            println!();
            println!("{}", self.paint(DIM, &t!("cli.discover.save_hint")));
        }
    }

    pub fn imported(
        &self,
        found: &[(&ImportCandidate, ResolvedEngine)],
        saved: &[ConnectionInfo],
        skipped: &[SkippedImport],
        dry_run: bool,
    ) {
        if self.format == Format::Json {
            let rows: Vec<_> = found.iter().map(|(candidate, _)| candidate).collect();
            let mut body = json!({ "connections": rows, "saved": saved, "dry_run": dry_run });
            if !skipped.is_empty() {
                body["skipped"] = json!(skipped);
            }
            return self.json(&body);
        }
        print!("{}", self.format_imported_text(found, saved, skipped, dry_run));
    }

    pub(crate) fn format_imported_text(
        &self,
        found: &[(&ImportCandidate, ResolvedEngine)],
        saved: &[ConnectionInfo],
        skipped: &[SkippedImport],
        dry_run: bool,
    ) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        if found.is_empty() && skipped.is_empty() {
            let _ = writeln!(out, "{} {}", t!("cli.import.none"), t!("cli.import.point_file"));
            return out;
        }
        for &(c, owner) in found {
            let env = environment_word(c.environment);
            let status = match (&c.saved_as, saved.iter().any(|s| s.name == c.alias)) {
                (Some(name), _) => self.paint(DIM, &t!("cli.import.already_saved", name = name)),
                (None, true) => self.paint(GREEN, &t!("cli.import.imported")),
                (None, false) => String::new(),
            };
            let target = format!(
                "{}{}{}",
                c.host,
                c.port.map(|p| format!(":{p}")).unwrap_or_default(),
                c.database.as_deref().map(|d| format!("/{d}")).unwrap_or_default()
            );
            let _ = writeln!(
                out,
                "{}  {}  {:<10}  {}  {}  {}",
                self.paint(BOLD, &format!("{:<28}", c.alias)),
                self.paint(DIM, &format!("{:<11}", env)),
                owner.label(),
                target,
                self.paint(DIM, &format!("({})", c.source.label())),
                status
            );
            if let Some(note) = &c.note {
                let _ = writeln!(out, "    {}", self.paint(YELLOW, note));
            }
            if !c.options_not_imported.is_empty() || c.unnamed_options_not_imported > 0 {
                let mut parts: Vec<String> = c.options_not_imported.clone();
                if c.unnamed_options_not_imported > 0 {
                    parts.push(t!(
                        "cli.import.options_not_imported_more",
                        count = c.unnamed_options_not_imported as i64
                    ));
                }
                let list = parts.join(", ");
                let _ =
                    writeln!(out, "    {}", self.paint(DIM, &t!("cli.import.options_not_imported", options = list)));
            }
        }
        for notice in skipped {
            let _ = writeln!(out, "  {}", self.paint(YELLOW, &notice.message));
        }
        if dry_run && found.iter().any(|(c, _)| c.saved_as.is_none()) {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{}",
                self.paint(DIM, &format!("{} {}", t!("cli.import.dry_run"), t!("cli.import.run_again")))
            );
        } else if saved.iter().any(|s| s.auth == AuthKind::PASSWORD) {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", self.paint(DIM, &t!("cli.import.passwords")));
        }
        out
    }

    fn server_line(&self, server: &ServerInfo) {
        println!(
            "{} {}{}",
            self.paint(GREEN, "✓"),
            t!("cli.server.line", product = &server.product, database = &server.database),
            server.cloud.as_deref().map(|c| format!(" · {c}")).unwrap_or_default()
        );
    }

    pub fn doctor(
        &self,
        info: &ConnectionInfo,
        server: ResolvedServer<'_>,
        locked: &[LockedCheck],
        acquisition: Option<&culprit_core::ProviderAcquisitionReport>,
    ) -> culprit_core::Result<()> {
        let engine = server.engine();
        let server = server.wire();
        if self.format == Format::Json {
            let server =
                culprit_model::present_json_value(server, culprit_model::AdvicePresentation::granted_for(engine))?;
            self.json(&json!({"connection":info,"server":server,"locked":locked,"provider_acquisition":acquisition}));
            return Ok(());
        }
        self.server_line(server);
        println!(
            "  {}{}",
            t!("cli.doctor.version", version = &server.version),
            server.edition.as_deref().map(|e| format!(" · {e}")).unwrap_or_default()
        );
        if let Some(started) = &server.started_at {
            println!("  {}", t!("cli.doctor.counters_since", since = started));
        }
        println!();
        for cap in &server.capabilities {
            println!("  {} {}", self.paint(GREEN, "✓"), cap.label_for_in(engine));
        }
        for m in &server.missing {
            println!("  {} {} — {}", self.paint(RED, "✗"), m.capability.label_for_in(engine), m.reason);
            if let Some(fix) = m.present_fix(culprit_model::AdviceDisclosure::Granted, engine.spec())? {
                println!("    {}", self.paint(DIM, &fix.replace('\n', "\n    ")));
            }
        }
        if !locked.is_empty() {
            println!();
            println!("{}", self.paint(BOLD, &t!("cli.doctor.locked")));
            for l in locked {
                let needs: Vec<String> = l.missing.iter().map(|c| c.label_for_in(engine)).collect();
                println!("  {}", t!("cli.doctor.needs", check = &l.check.title, needs = format::list(&needs)));
            }
        }
        Ok(())
    }

    pub(crate) fn current_acquisition(&self, report: &culprit_core::ProviderAcquisitionReport) {
        if self.format != Format::Json {
            println!("{}", culprit_workspace::presentation::native::provider_acquisition_brief(report));
        }
    }
    pub(crate) fn observed_probe(
        &self,
        attempt: &culprit_core::ObservedProbeAttempt,
        roster: &culprit_core::Roster,
    ) -> culprit_core::Result<()> {
        if self.format == Format::Json {
            self.json(&culprit_workspace::present_probe_attempt(attempt, roster)?);
            return Ok(());
        }
        if let culprit_core::ProbeOutcome::Connected { server } = &attempt.outcome {
            self.server_line(server);
        }
        self.current_acquisition(&attempt.acquisition);
        Ok(())
    }
    pub(crate) fn acquisition_failure(
        &self,
        summary: &culprit_core::ProviderAcquisitionReport,
        error: &culprit_core::Error,
    ) {
        if self.format == Format::Json {
            self.json(&json!({"error":error,"provider_acquisition":summary}));
        } else {
            println!("{}", culprit_workspace::presentation::native::provider_acquisition_brief(summary));
        }
    }
    pub fn scan(
        &self,
        admitted: &culprit_core::ResolvedReport<'_>,
        full: bool,
        dir: &Path,
    ) -> culprit_core::Result<()> {
        let report = &disclosure::report(admitted)?;
        let path = dir.join(format!("{}.json", report.snapshot.id));
        match self.format {
            Format::Json => self.json(&published_report_json(admitted, report, (!full).then_some(path.as_path()))?),
            Format::Sarif => {
                let list: Vec<&Finding> = report.findings.iter().collect();
                self.json(&sarif::findings_sarif(
                    culprit_model::AdvicePresentation::redacted_for(admitted.snapshot().engine()),
                    &list,
                    None,
                    None,
                )?);
            }
            Format::Md => print!("{}", markdown_report(report)),
            Format::Text => {
                self.scan_text(report, full, &path);
            }
        }
        Ok(())
    }

    fn scan_text(&self, report: &Report, full: bool, path: &Path) {
        let s = &report.snapshot;
        println!(
            "{}",
            t!(
                "cli.scan.line",
                connection = self.paint(BOLD, &s.connection),
                product = &s.server.product,
                database = &s.server.database,
                duration = format::duration(s.duration_ms)
            )
        );
        if let Some(w) = &s.workload {
            // Under 20 hours of history a per-day figure would be an extrapolation: say what was measured, and over what.
            let time = if w.measurement_hours().is_none_or(|hours| hours < 20.0) {
                t!("cli.scan.time_over", time = format::duration(w.total_time_ms), window = w.window_phrase())
            } else {
                t!(
                    "cli.scan.time_per_day",
                    time = format::duration(w.per_day(w.total_time_ms).expect("a measured positive window"))
                )
            };
            let queries = t!(
                "cli.scan.queries",
                n = w.query_count,
                count = format::count(w.query_count),
                source = w.source_name()
            );
            println!("{}", self.paint(DIM, &format!("{queries} · {time}")));
        }
        println!();
        self.findings_text(
            report,
            &culprit_workspace::presentation::findings::select(report, None, Severity::Low).collect::<Vec<_>>(),
        );
        for section in ReportSections::prepared(&report.operational).iter() {
            println!("\n{}", section.text());
        }
        for text in culprit_workspace::presentation::native::scan_text(&report.operational, full) {
            println!("\n{text}");
        }
        if !s.notes.is_empty() {
            println!();
            for n in &s.notes {
                println!("{} {}", self.paint(YELLOW, "!"), n.message);
            }
        }
        println!();
        println!("{}", self.paint(DIM, &t!("cli.scan.saved", path = path.display().to_string())));
    }

    pub fn lint_sql(
        &self,
        report: &Report,
        batches: &[(Option<String>, String, Vec<Finding>)],
        engine: ResolvedEngine,
    ) -> culprit_core::Result<()> {
        // The local lint command returns edits to the exact script supplied by its caller.
        let target = culprit_model::AdvicePresentation::granted_for(engine);
        if self.format == Format::Sarif {
            let refs: Vec<(Option<&str>, Option<&str>, &[Finding])> =
                batches.iter().map(|(uri, sql, fs)| (uri.as_deref(), Some(sql.as_str()), fs.as_slice())).collect();
            self.json(&sarif::findings_sarif_batches(target, &refs)?);
            return Ok(());
        }
        if self.format == Format::Json {
            let summary = culprit_model::present_json_value(&report.summary, target)?;
            let findings = culprit_model::present_json_value(&report.findings, target)?;
            self.json(&json!({ "summary": summary, "findings": findings }));
            return Ok(());
        }
        if self.format == Format::Md {
            let mut md = markdown_report(report);
            for (i, f) in report.findings.iter().enumerate() {
                md.push_str(&format!("\n### {}. {}\n\n{}\n", i + 1, f.title, f.summary));
                if let Some(fix) = &f.fix {
                    md.push_str(&format!("\n**{}** {}\n", t!("cli.fix"), fix.summary));
                    if let Some(sql) = &fix.sql {
                        let sql = target.present_suggested(sql)?;
                        md.push_str(&format!("\n```sql\n{}\n```\n", sql.trim()));
                    }
                }
            }
            print!("{md}");
            return Ok(());
        }
        println!("{}", self.paint(BOLD, &report.summary.headline));
        for (i, f) in report.findings.iter().enumerate() {
            println!();
            println!(
                "{:>3}  {}  {}  {}",
                i + 1,
                self.severity_mark(f.severity),
                self.paint(BOLD, &f.title),
                self.paint(DIM, &format!("· {}", f.impact.label))
            );
            println!("       {}", self.paint(DIM, &f.id));
            println!("       {}", f.summary);
            if let Some(fix) = &f.fix {
                println!("       {} {}", self.paint(BOLD, &t!("cli.fix")), fix.summary);
                if let Some(sql) = &fix.sql {
                    for line in target.present_suggested(sql)?.lines() {
                        println!("           {}", self.paint(BLUE, line));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn findings(&self, report: &culprit_core::ResolvedReport<'_>, min: Severity) -> culprit_core::Result<()> {
        self.findings_published(report, &disclosure::report(report)?, min)
    }

    fn findings_published(
        &self,
        admitted: &culprit_core::ResolvedReport<'_>,
        report: &Report,
        min: Severity,
    ) -> culprit_core::Result<()> {
        let list: Vec<_> = culprit_workspace::presentation::findings::select(report, None, min).collect();
        if self.format == Format::Json {
            let filtered;
            let report = if list.len() == report.findings.len() {
                report
            } else {
                filtered = Report { findings: list.into_iter().cloned().collect(), ..report.clone() };
                &filtered
            };
            self.json(&published_report_json(admitted, report, None)?);
            return Ok(());
        }
        if self.format == Format::Sarif {
            self.json(&sarif::findings_sarif(
                culprit_model::AdvicePresentation::redacted_for(admitted.snapshot().engine()),
                &list,
                None,
                None,
            )?);
            return Ok(());
        }
        if self.format == Format::Md {
            print!("{}", markdown_report_with(report, &list));
            return Ok(());
        }
        self.findings_text(report, &list);
        Ok(())
    }

    fn findings_text(&self, report: &Report, list: &[&Finding]) {
        println!("{}", self.paint(BOLD, &report.summary.headline));
        println!();
        // Findings whose queries stopped running come last, under their own heading: likely fixed or changed by a deploy.
        let (active, stopped): (Vec<&Finding>, Vec<&Finding>) = list.iter().partition(|f| f.is_actionable());
        for (i, f) in active.iter().enumerate() {
            println!(
                "{:>3}  {}  {}  {}",
                i + 1,
                self.severity_mark(f.severity),
                f.title,
                self.paint(DIM, &format!("· {}", f.impact.label))
            );
            println!("       {}", self.paint(DIM, &f.id));
        }
        if !stopped.is_empty() {
            println!();
            println!("{}", self.paint(BOLD, &t!("cli.findings.history", count = stopped.len().to_string())));
            for (i, f) in stopped.iter().enumerate() {
                println!("{:>3}  {}  {}", active.len() + i + 1, self.paint(DIM, "○"), self.paint(DIM, &f.title));
                println!("       {}", self.paint(DIM, &f.id));
            }
        }
        let list: Vec<&Finding> = active.iter().chain(stopped.iter()).copied().collect();
        if !report.assessments.is_empty() {
            let assessed =
                report.assessments.iter().filter(|a| a.status == culprit_core::CheckStatus::Assessed).count();
            let limited = report
                .assessments
                .iter()
                .filter(|a| {
                    matches!(
                        a.status,
                        culprit_core::CheckStatus::Unavailable | culprit_core::CheckStatus::InsufficientEvidence
                    ) || (a.status == culprit_core::CheckStatus::Findings && a.reason.is_some())
                })
                .count();
            let coverage = format!(
                "{} {}",
                t!("cli.findings.coverage", assessed = assessed, limited = limited),
                t!("cli.findings.coverage_json")
            );
            println!("\n{}", self.paint(DIM, &coverage));
        }
        if !report.locked.is_empty() {
            println!();
            let names: Vec<String> = report.locked.iter().map(|l| l.check.title.clone()).collect();
            let n = names.len();
            println!(
                "{} {} {}",
                self.paint(YELLOW, "!"),
                t!("cli.findings.locked", n = n, count = n.to_string(), names = format::list(&names)),
                t!("cli.findings.see_doctor", connection = &report.snapshot.connection)
            );
        }
        if let Some(first) = list.first() {
            println!();
            let command = format!("culprit show {} '{}'", report.snapshot.connection, first.id);
            println!("{}", self.paint(DIM, &t!("cli.next", command = command)));
        }
    }

    pub fn show_in(&self, admitted: &culprit_core::ResolvedReport<'_>, finding: &Finding) -> culprit_core::Result<()> {
        let policy = SqlDisclosure::redacted(admitted.snapshot().engine());
        let report = admitted.wire();
        let mut finding = finding.clone();
        let masker = culprit_workspace::presentation::mask::IdentityMasker::for_report(report);
        culprit_workspace::presentation::findings::project_with(
            &mut finding,
            policy,
            culprit_workspace::presentation::findings::FixSql::ReportGrammar,
            &masker,
        )?;
        let brief = format!(
            "{} · {}
{}",
            finding.id,
            finding.actionability.label(),
            finding.summary
        );
        if self.format == Format::Json {
            let queries = finding
                .queries
                .iter()
                .filter_map(|r| report.snapshot.workload.as_ref()?.query(&r.id))
                .map(|q| query_json_in(admitted, q))
                .collect::<culprit_core::Result<Vec<_>>>()?;
            let finding = culprit_model::present_json_value(&finding, policy.advice_presentation())?;
            self.json(&json!({ "finding": finding, "queries": queries, "brief": brief }));
        } else {
            print!("{brief}");
        }
        Ok(())
    }

    pub fn top_in(
        &self,
        admitted: &culprit_core::ResolvedReport<'_>,
        by: QueryOrder,
        limit: usize,
    ) -> culprit_core::Result<()> {
        let report = admitted.wire();
        let Some(w) = &report.snapshot.workload else {
            let why = report.summary.no_workload.clone().unwrap_or_else(|| t!("cli.top.no_history"));
            if self.format == Format::Json {
                self.json(&json!({ "queries": [], "note": why }));
                return Ok(());
            }
            println!("{why}");
            return Ok(());
        };
        let queries = by.ranked(w, limit);
        if self.format == Format::Json {
            let list = queries.iter().map(|q| query_json_in(admitted, q)).collect::<culprit_core::Result<Vec<_>>>()?;
            self.json(&json!({ "source": w.source, "window_hours": w.measurement_hours(), "queries": list }));
            return Ok(());
        }
        // Under 20 hours of history, runs per day would be an extrapolation: show the runs counted, and over what.
        let short_window = w.measurement_hours().is_none_or(|hours| hours < 20.0);
        let span = format::duration(w.measurement_hours().unwrap_or_default() * 3_600_000.0);
        // On a source of running totals, what Culprit's scans measured of the statements they did, as every surface
        // states it; the source's totals for the rest.
        let scans = queries.iter().filter_map(|q| w.scans_of(q)).max_by(|a, b| a.hours.total_cmp(&b.hours));
        let header = match &scans {
            Some(s) => t!("cli.top.header_scans", source = w.source_name(), scans = s.phrase()),
            None if short_window => t!("cli.top.header_short", source = w.source_name(), window = w.window_phrase()),
            None => t!("cli.top.header", source = w.source_name(), span = span),
        };
        println!("{}", self.paint(DIM, &header));
        for q in queries {
            let policy = SqlDisclosure::redacted(admitted.snapshot().engine());
            let preview =
                culprit_workspace::presentation::statement::bounded_template(&policy.sql(&q.text), policy, 90);
            let short = preview.split_whitespace().collect::<Vec<_>>().join(" ");
            // A burst, or fewer runs than days, has no rate a day: when it ran is said after the statement.
            let burst = w.cadence(q).is_burst();
            let runs = match w.scans_of(q).filter(|_| !burst) {
                Some(s) => Some(s.per_day(s.runs)),
                None if short_window && !burst => Some(q.executions),
                None => w.runs_per_day_of(q),
            };
            let ran =
                if runs.is_none() { self.paint(DIM, &format!("  ({})", w.how_often_of(q))) } else { String::new() };
            println!(
                "{:>5}  {:>8}  {:>9}  {}  {}{ran}",
                format::percent(w.statement_share(q)),
                runs.map_or_else(|| "—".to_string(), format::count),
                format::duration(w.statement_mean_ms(q)),
                self.paint(DIM, &format!("{:<8}", q.id)),
                short
            );
        }
        Ok(())
    }

    pub fn sources(&self, engines: &[(culprit_core::ResolvedEngine, &[culprit_core::Source])]) {
        if self.format == Format::Json {
            let by_engine: serde_json::Map<String, Value> =
                engines.iter().map(|(e, s)| (e.id().to_string(), json!(s))).collect();
            return self.json(&Value::Object(by_engine));
        }
        for (engine, sources) in engines.iter().filter(|(_, s)| !s.is_empty()) {
            println!("{}", self.paint(BOLD, engine.label()));
            for s in *sources {
                let delivers: Vec<String> = s.delivers.iter().map(|c| c.label_for_in(*engine)).collect();
                println!(
                    "  {:<25} {}",
                    s.name,
                    self.paint(
                        DIM,
                        &if delivers.is_empty() {
                            t!("cli.sources.adds_detail", reads = s.description())
                        } else {
                            format!("{} · {}", s.description(), delivers.join(", "))
                        }
                    )
                );
            }
        }
    }

    pub fn checks_in(&self, checks: &[CheckInfo], roster: &culprit_core::Roster) -> culprit_core::Result<()> {
        let admitted = checks
            .iter()
            .map(|check| check.engines.iter().map(|id| roster.require(id)).collect::<culprit_core::Result<Vec<_>>>())
            .collect::<culprit_core::Result<Vec<_>>>()?;
        if self.format == Format::Json {
            self.json(&json!(checks));
            return Ok(());
        }
        for (c, engines) in checks.iter().zip(admitted) {
            let engines: Vec<&str> = engines
                .iter()
                .map(|engine| engine.spec().connection.display.check_family.unwrap_or_else(|| engine.label()))
                .collect();
            println!("{}  {}", self.paint(BOLD, &format!("{:<16}", c.id.as_str())), c.title);
            println!("{}", self.paint(DIM, &format!("{:<18}{} · {}", "", engines.join(", "), c.description)));
        }
        Ok(())
    }
}

fn query_json_in(admitted: &culprit_core::ResolvedReport<'_>, q: &QueryStat) -> culprit_core::Result<Value> {
    let policy = SqlDisclosure::redacted(admitted.snapshot().engine());
    let report = admitted.wire();
    let w = report.snapshot.workload.as_ref();
    let view = q
        .plan
        .as_ref()
        .map(|plan| culprit_core::engines::PlanView::resolve(plan, admitted.snapshot().roster()))
        .transpose()?;
    let hot = view.and_then(|view| {
        use culprit_plans::view::{StepShare, hottest_step_in};
        let (n, share) = hottest_step_in(culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable())?;
        let plan_policy = policy.for_owner(view.policy());
        let (object, index) = plan_policy.plan_labels(n);
        let mut operator = json!({
            "op": format!("{:?}", n.kind),
            "object": object,
            "index": index,
            "predicate": n.predicate.as_deref().map(|sql| plan_policy.expression(sql)),
            "cost_share": match share {
                StepShare::EstimatedCost(cost) => Some(cost),
                StepShare::MeasuredTime { .. } => culprit_core::analysis::plan_presentation::PlanInput::from_view(view).step_share(n),
            },
            "warnings": n.warnings,
        });
        if let StepShare::MeasuredTime { share, .. } = share {
            operator["time_share"] = json!(share);
        }
        Some(operator)
    });
    Ok(json!({
        "id": q.id,
        "text": policy.sql(&q.text),
        "object_name": q.object_name.as_deref().and_then(|name| policy.object_name(name)),
        // Share, runs a day and average as every surface states them: over Culprit's scans where they measured it
        // (`measured_over`), with the source's totals beside them where those differ twofold (`totals`).
        "db_time_share": w.map(|w| w.statement_share(q)),
        // Per day only from a day's worth of history (20 hours); `runs` and `window_hours` are what was measured.
        // Null for a burst or fewer runs than days, said in `how_often` by when it ran.
        "runs_per_day": w.and_then(|w| match w.scans_of(q).filter(|_| !w.cadence(q).is_burst()) {
            Some(s) => Some(s.per_day(s.runs)),
            None => w.runs_per_day_of(q),
        }),
        "how_often": w.map(|w| w.cost_of(q).runs),
        "window_hours": w.and_then(|w| w.measurement_hours()),
        "measured_over": w.and_then(|w| w.scans_of(q)).map(|s| s.phrase()),
        "totals": w.and_then(|w| w.cost_of(q).totals),
        "mean_time_ms": w.map_or(q.mean_time_ms, |w| w.statement_mean_ms(q)),
        "max_time_ms": q.max_time_ms,
        "cpu_time_ms": q.cpu_time_ms,
        "rows_per_run": q.rows_per_execution(),
        "reads_per_run": q.reads_per_execution(),
        "runs": q.executions,
        "plans": q.plans.len(),
        // Fastest run and, where the engine keeps them, percentiles and a run-time histogram.
        "spread": q.spread,
        // Failed and cancelled runs, planning and JIT time, log bytes, estimated row width: null where not kept.
        "costs": q.costs,
        "variant_family": q.variant_family,
        // Per plan, when there are several: how each one's run times spread and what values it was compiled for.
        "plan_spread": (q.plans.len() > 1).then(|| {
            q.plans
                .iter()
                .map(|p| {
                    json!({
                        "plan_id": p.id,
                        "runs": p.executions,
                        "mean_ms": p.mean_time_ms,
                        "min_ms": p.min_time_ms,
                        "max_ms": p.max_time_ms,
                        "stddev_ms": p.stddev_time_ms,
                        "compiled": Option::<String>::None,
                    })
                })
                .collect::<Vec<_>>()
        }),
        "hottest_operator": hot,
        // Average duration per run in each timeline bucket (null where it didn't run or the source can't tell).
        "trend_mean_ms": q.trend.as_ref().map(|t| {
            (0..t.time_ms.len()).map(|i| t.mean_ms(i).map(|m| (m * 100.0).round() / 100.0)).collect::<Vec<_>>()
        }),
    }))
}

pub(super) fn markdown_report(report: &Report) -> String {
    markdown_report_with(report, &report.findings.iter().collect::<Vec<_>>())
}

fn markdown_report_with(report: &Report, findings: &[&Finding]) -> String {
    let s = &report.snapshot;
    let mut out = format!(
        "# {}\n\n{}\n\n**{}**\n\n",
        t!("cli.md.report_title", connection = &s.connection),
        t!(
            "cli.md.report_line",
            product = &s.server.product,
            database = format!("`{}`", s.server.database),
            when = culprit_core::changes::dated_time(&s.taken_at)
        ),
        report.summary.headline
    );
    let (active, stopped): (Vec<&Finding>, Vec<&Finding>) = findings.iter().copied().partition(|f| f.is_actionable());
    let table = |out: &mut String, list: &[&Finding], from: usize| {
        out.push_str(&format!(
            "| # | {} | {} | {} | {} |\n|---|---|---|---|---|\n",
            t!("cli.md.status"),
            t!("cli.md.finding"),
            t!("cli.md.impact"),
            t!("cli.md.id")
        ));
        for (i, f) in list.iter().enumerate() {
            out.push_str(&format!(
                "| {} | {} | {} | {} | `{}` |\n",
                from + i + 1,
                if f.inactive { t!("cli.stopped_running") } else { f.actionability.label() },
                md_cell(&f.title),
                md_cell(&f.impact.label),
                f.id.replace('`', "'")
            ));
        }
    };
    table(&mut out, &active, 0);
    if !stopped.is_empty() {
        out.push_str(&format!("\n## {}\n\n", t!("cli.findings.history", count = stopped.len().to_string())));
        table(&mut out, &stopped, active.len());
    }
    out.push_str(&culprit_workspace::presentation::native::scan_markdown(&report.operational));
    for section in ReportSections::prepared(&report.operational).iter() {
        out.push('\n');
        out.push_str(&section.markdown());
    }
    out
}

/// Use the admitted owner's branding for the recorded server product when it distinguishes one.
pub(super) fn engine_name(c: &ConnectionInfo, owner: ResolvedEngine) -> &'static str {
    let display = &owner.spec().connection.display;
    display
        .saved_product
        .and_then(|label| label(c.last_report.as_ref()?.product.as_deref()?))
        .unwrap_or_else(|| owner.label())
}

/// Database text in a Markdown table cell: pipes would split the row, and HTML would render where the report is pasted.
pub(super) fn md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace('<', "&lt;").replace('>', "&gt;").replace('\n', " ")
}

pub(super) fn kb(value: f64) -> String {
    if value >= 1024.0 * 1024.0 {
        t!("common.bytes.gb", n = format::digits(format!("{:.1}", value / 1024.0 / 1024.0)))
    } else if value >= 1024.0 {
        t!("common.bytes.mb", n = format::digits(format!("{:.1}", value / 1024.0)))
    } else {
        t!("common.bytes.kb", n = format::digits(format!("{value:.0}")))
    }
}

pub(super) fn bar(fraction: f64, width: usize) -> String {
    let filled = ((fraction.clamp(0.0, 1.0) * width as f64).round() as usize).min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}
