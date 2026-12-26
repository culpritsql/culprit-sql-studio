mod delivery;
mod diff;
pub(crate) mod disclosure;
pub(crate) mod lint;
pub(crate) mod sarif;
#[cfg(test)]
mod section_tests;
#[cfg(test)]
mod tests;
mod views;
pub(crate) use views::session_work;

use std::hash::{BuildHasher, RandomState};
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::LazyLock;

use clap::ValueEnum;
use culprit_core::{Finding, Report};
use culprit_model::check_evidence::unlisted_findings;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{
    AuthKind, Engine, Environment, ResolvedServer, ServerInfo, Severity,
    error::{
        Error, ErrorDiagnostic, FailureClass, HttpFailure, PressureReading, ReadStep, StepTime, StoppedRead,
        StorageCode, TimeLimit,
    },
    finding::{CheckInfo, LockedCheck},
    format, t,
};
use culprit_protocol::SessionActionOutcome;
use culprit_workspace::{
    ConnectionInfo, DiscoveredDatabase, ImportCandidate, SkippedImport,
    presentation::{
        records::{self, QueryDetail},
        sections::ReportSections,
    },
};
use serde_json::{Value, json};

use culprit_checks::query_ranking::QueryOrder;

use crate::report_target::ReportTarget;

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
        locator.map(|locator| t!("cli.error.locator", locator = locator.to_string())),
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
        diagnostic
            .and_then(ErrorDiagnostic::native_code)
            .map(|code| t!("cli.error.database_code", code = code.to_string())),
        retry.map(|seconds| t!("cli.error.retry_after", delay = format::duration(f64::from(seconds) * 1_000.0))),
        diagnostic.and_then(|diagnostic| diagnostic.pressure.as_ref()).map(pressure_line),
        diagnostic.and_then(|diagnostic| diagnostic.refusal.as_ref()).map(|refusal| refusal.message().render()),
    ]
    .into_iter()
    .flatten()
    .chain(diagnostic.and_then(|diagnostic| diagnostic.stopped_read.as_ref()).into_iter().flat_map(stopped_lines))
}

/// Where a read was when it ended early, and what took the time.
fn stopped_lines(read: &StoppedRead) -> impl Iterator<Item = String> + use<> {
    let step = |step| match step {
        ReadStep::Connect => "connect",
        ReadStep::Describe => "describe",
        ReadStep::Page => "page",
        ReadStep::Recheck => "recheck",
    };
    let part = |time: &StepTime| {
        t!("cli.error.stopped.part", step = step(time.step), elapsed = format::duration(time.elapsed_ms))
    };
    let parts = read.steps.iter().map(part).collect::<Vec<_>>().join(" · ");
    let page = read.page.map(|page| page.to_string()).unwrap_or_default();
    let stopped_in = |known| match (known, &read.stream) {
        (ReadStep::Page, Some(stream)) => {
            t!("cli.error.stopped.step", step = "stream", page = page, stream = stream.as_str())
        }
        _ => t!("cli.error.stopped.step", step = step(known), page = page, stream = ""),
    };
    let limit = |limit| match limit {
        TimeLimit::Statement => "statement",
        TimeLimit::Capture => "capture",
    };
    let confirmed = if read.stop_confirmed { "yes" } else { "no" };
    [
        read.step.map(stopped_in),
        read.interval
            .as_ref()
            .map(|asked| t!("cli.error.stopped.interval", from = asked.from.as_str(), until = asked.until.as_str())),
        read.limit.map(|known| t!("cli.error.stopped.limit", limit = limit(known))),
        read.refused.as_ref().map(|answer| answer.message().render()),
        read.statement.as_ref().map(|statement| {
            let (id, elapsed) = (statement.template_id.as_str(), format::duration(statement.elapsed_ms));
            match statement.first_row_ms.map(format::duration) {
                Some(first) => {
                    t!("cli.error.stopped.first_row", statement = id, elapsed = elapsed, first_row = first)
                }
                None => t!("cli.error.stopped.no_row", statement = id, elapsed = elapsed),
            }
        }),
        (!parts.is_empty()).then(|| t!("cli.error.stopped.parts", parts = parts)),
        // A refused answer is the end of its statement, so only a doubt about it needs a line.
        (read.refused.is_none() || !read.stop_confirmed).then(|| t!("cli.error.stopped.end", confirmed = confirmed)),
    ]
    .into_iter()
    .flatten()
}

/// The load that put off a read. A number that the server didn't give is named as missing.
fn pressure_line(reading: &PressureReading) -> String {
    use culprit_model::MeasurementScope;
    let scope = match reading.scope {
        MeasurementScope::Database => "database",
        MeasurementScope::Pool => "pool",
        _ => "server",
    };
    let age = reading.sample_age_seconds.map(|age| format::duration(f64::from(age) * 1_000.0));
    match (&reading.metric, reading.value.zip(reading.limit), age) {
        (Some(metric), Some((value, limit)), Some(age)) => t!(
            "cli.error.pressure",
            metric = metric.as_str(),
            value = format::count(value),
            limit = format::count(limit),
            scope = scope,
            age = age
        ),
        (Some(metric), None, _) => t!("cli.error.pressure.no_value", metric = metric.as_str(), scope = scope),
        (_, _, Some(age)) => t!("cli.error.pressure.old_sample", scope = scope, age = age),
        (_, _, None) => t!("cli.error.pressure.no_sample", scope = scope),
    }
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
    t!("cli.environment", environment = environment.as_str())
}

/// "Estimated plan": a plan's kind as a label.
pub(crate) fn plan_kind(kind: culprit_model::plan::PlanKind) -> String {
    match kind {
        culprit_model::plan::PlanKind::Compiled => t!("common.plan_kind.compiled"),
        culprit_model::plan::PlanKind::Estimated => t!("common.plan_kind.estimated"),
        culprit_model::plan::PlanKind::Generic => t!("common.plan_kind.generic"),
        culprit_model::plan::PlanKind::Actual => t!("common.plan_kind.actual"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Json,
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
) -> culprit_model::error::Result<Value> {
    let owner = source.snapshot();
    culprit_model::present_json_for_engine(
        &report_json(report, path),
        owner.engine(),
        owner.roster(),
        culprit_model::AdviceDisclosure::Redacted,
    )
}

fn report_json<'a>(report: &'a Report, report_path: Option<&'a Path>) -> impl serde::Serialize + 'a {
    ReportJson {
        schema_version: REPORT_JSON_VERSION,
        report_path,
        report: culprit_workspace::reports::display(report).cli_v1(),
    }
}

pub struct Out {
    pub(super) format: Format,
    color: bool,
    delivery: delivery::Delivery,
}

pub(super) struct Style(&'static str);

/// Starts a mark. Unicode reserves this character for use inside a program, but a database name can still contain it.
const MARK_START: char = '\u{fdef}';

/// Marks a colour that [`Out::paint`] chose. Only [`screen`] turns it into an escape sequence. Its number is new in each
/// process, so no name in a database can forge a mark.
static COLOR_MARK: LazyLock<String> = LazyLock::new(|| {
    let number = RandomState::new().hash_one(MARK_START);
    format!("{MARK_START}{number:016x}")
});

/// Text as a terminal may get it. A control character that came with a name or a statement is written out, so only
/// [`Out::paint`] can colour a line or move the cursor.
pub(crate) fn screen(text: &str) -> String {
    let mut shown = format::terminal_text(text).into_owned();
    for style in [RESET, BOLD, DIM, RED, YELLOW, BLUE, GREEN, CYAN] {
        shown = shown.replace(&painted(&COLOR_MARK, &style), &painted("\x1b", &style));
    }
    // What is left came with the text.
    shown.replace(MARK_START, &MARK_START.escape_unicode().to_string())
}

fn painted(mark: &str, style: &Style) -> String {
    format!("{mark}[{}m", style.0)
}

const RESET: Style = Style("0");
pub(super) const BOLD: Style = Style("1");
pub(super) const DIM: Style = Style("2");
pub(super) const RED: Style = Style("31");
pub(super) const YELLOW: Style = Style("33");
pub(super) const BLUE: Style = Style("34");
pub(super) const GREEN: Style = Style("32");
pub(super) const CYAN: Style = Style("36");

impl Out {
    pub fn new(format: Format) -> Out {
        let color = format == Format::Text && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Self { format, color, delivery: delivery::Delivery::stdout() }
    }

    #[cfg(test)]
    pub(super) fn plain(format: Format, capture: Option<std::fs::File>) -> Self {
        let capture = capture.map(std::io::LineWriter::new);
        let delivery = capture.map_or_else(delivery::Delivery::stdout, delivery::Delivery::capture);
        Self { format, color: false, delivery }
    }

    pub(super) fn document(&self, render: impl FnOnce(&mut dyn Write) -> std::io::Result<()>) {
        // Non-streaming commands report the first failed document at their common flush.
        let _ = self.write(render);
    }

    fn write(&self, render: impl FnOnce(&mut dyn Write) -> std::io::Result<()>) -> culprit_model::Result<()> {
        self.deliver(|writer| render(writer).map_err(|_| delivery::output_failed()))
    }

    pub(super) fn bytes(&self, bytes: &[u8]) -> culprit_model::Result<()> {
        self.write(|writer| writer.write_all(bytes))
    }

    /// A long-running collector must observe a failed consumer before it starts more work.
    pub(super) fn event(&self, line: impl std::fmt::Display) -> culprit_model::Result<()> {
        self.write(|writer| writeln!(writer, "{line}"))?;
        self.flush()
    }

    /// Everything a command prints as text goes through here on its way to the terminal.
    pub(super) fn deliver<T>(
        &self,
        render: impl FnOnce(&mut dyn Write) -> culprit_model::Result<T>,
    ) -> culprit_model::Result<T> {
        self.delivery.deliver(|writer| match self.format {
            Format::Json | Format::Sarif => render(writer),
            Format::Text | Format::Md => {
                let mut text = Vec::new();
                let result = render(&mut text)?;
                let text = screen(&String::from_utf8_lossy(&text));
                writer.write_all(text.as_bytes()).map_err(|_| delivery::output_failed())?;
                Ok(result)
            }
        })
    }

    pub(super) fn line(&self, text: impl std::fmt::Display) {
        self.document(|writer| writeln!(writer, "{text}"));
    }

    pub(super) fn text(&self, text: impl std::fmt::Display) {
        self.document(|writer| write!(writer, "{text}"));
    }

    pub(super) fn flush(&self) -> culprit_model::Result<()> {
        self.delivery.flush()
    }

    pub(super) fn paint(&self, style: Style, text: &str) -> String {
        if !self.color {
            return text.to_string();
        }
        format!("{}{text}{}", painted(&COLOR_MARK, &style), painted(&COLOR_MARK, &RESET))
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

    pub fn cyan(&self, text: &str) -> String {
        self.paint(CYAN, text)
    }

    pub(super) fn json(&self, value: &impl serde::Serialize) {
        let _ = self.delivery.write(|writer| {
            serde_json::to_writer_pretty(&mut *writer, value)?;
            writeln!(writer)
        });
    }

    pub fn progress(&self, message: &str) {
        if self.format == Format::Text && std::io::stderr().is_terminal() {
            self.note(&self.paint(DIM, message));
        }
    }

    pub fn done(&self, message: &str) {
        self.done_with_warnings(message, &[]);
    }

    pub fn warning(&self, message: &str) {
        if matches!(self.format, Format::Text | Format::Md) {
            self.note(message);
        }
    }

    /// A line beside the answer, on standard error.
    pub fn note(&self, message: &str) {
        let _ = writeln!(std::io::stderr(), "{}", screen(message));
    }

    pub fn done_with_warnings(&self, message: &str, warnings: &[String]) {
        match self.format {
            Format::Json => self.json_with_warnings(json!({ "ok": true, "message": message }), warnings),
            _ => self.line(format_args!("{message}")),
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
        let mut lines = vec![format!("{} {}", self.paint(RED, &t!("cli.error")), error.message)];
        lines.extend(error.hint.as_ref().map(|hint| format!("{} {hint}", self.paint(DIM, &t!("cli.hint")))));
        lines.extend(diagnostic_lines(error.diagnostic()));
        if immediate_operation {
            lines.extend(culprit_model::error::local_operation_error_detail(error));
        }
        let _ = writeln!(stderr, "{}", screen(&lines.join("\n")));
    }

    pub(super) fn severity_mark(&self, s: Severity) -> String {
        match s {
            Severity::High => self.paint(RED, "●"),
            Severity::Medium => self.paint(YELLOW, "●"),
            Severity::Low => self.paint(BLUE, "●"),
        }
    }

    pub fn connections(&self, list: &[(&ConnectionInfo, Engine)]) {
        if self.format == Format::Json {
            let rows: Vec<_> = list.iter().map(|(connection, _)| connection).collect();
            return self.json(&json!(rows));
        }
        if list.is_empty() {
            self.line(format_args!(
                "{} {}\n  culprit conn add <name> --url '<connection string>' --env development",
                t!("cli.connections.none"),
                t!("cli.connections.add_one")
            ));
            return;
        }
        for &(c, owner) in list {
            let env = environment_word(c.environment);
            let last = last_scan(c);
            self.line(format_args!(
                "{}  {:<11}  {}  {}",
                self.paint(BOLD, &format!("{:<20}", c.name)),
                engine_name(c, owner),
                self.paint(DIM, &format!("{:<12}", env)),
                self.paint(DIM, &format!("{}  ·  {last}", c.display))
            ));
        }
    }

    fn warn_after_save(&self, info: &ConnectionInfo) -> Option<String> {
        use culprit_workspace::ConnectionSaveWarning;
        let warning = match info.save_warning? {
            ConnectionSaveWarning::DurabilityUnconfirmed => {
                format!("{}  {}", info.name, t!("engine.store.sync_unconfirmed"))
            }
            ConnectionSaveWarning::StandaloneReportsNotMoved => {
                t!("cli.connections.standalone_reports_not_moved", name = &info.name)
            }
            ConnectionSaveWarning::ReplacedReportsNotMoved => {
                t!("cli.connections.replaced_reports_not_moved", name = &info.name)
            }
        };
        self.warning(&warning);
        Some(warning)
    }

    pub fn connection_updated(&self, info: &ConnectionInfo, message: &str) {
        self.done_with_warnings(message, self.warn_after_save(info).as_slice());
    }

    /// `server`: what the connection test found, so a MariaDB server is named as itself.
    pub fn connection_added(
        &self,
        info: &ConnectionInfo,
        owner: Engine,
        server: Option<ResolvedServer<'_>>,
        acquisition: Option<&culprit_core::ProviderAcquisitionReport>,
        warnings: &[String],
    ) {
        if self.format == Format::Json {
            return self.json_with_warnings(json!({"connection":info,"provider_acquisition":acquisition}), warnings);
        }
        let engine = server.as_ref().map(ResolvedServer::name).unwrap_or_else(|| engine_name(info, owner));
        let name = self.paint(BOLD, &info.name);
        self.line(t!("cli.connections.saved", name = name, engine = engine, display = &info.display));
        self.warn_after_save(info);
        if let Some(log) = &info.query_log {
            self.line(t!("cli.connections.query_log", log = log, name = &info.name));
        } else if let Some(key) = owner.spec().connection.display.external_history_hint {
            let hint = culprit_model::i18n::t(key, &[("name", info.name.as_str().into())]);
            self.line(format_args!("{} {hint}", t!("cli.connections.no_query_log")));
        }
        self.line(t!("cli.next", command = format!("culprit scan {}", info.name)));
    }

    pub fn connection_renamed(&self, old: &str, info: &ConnectionInfo) {
        if self.format == Format::Json {
            return self.json(&json!(info));
        }
        self.line(t!("cli.connections.renamed", old = old, new = self.paint(BOLD, &info.name)));
        self.warn_after_save(info);
    }

    pub fn discovered(
        &self,
        found: &[(&DiscoveredDatabase, Engine)],
        saved: &[ConnectionInfo],
        has_more: bool,
        warnings: &[String],
    ) {
        if self.format == Format::Json {
            let rows: Vec<_> = found.iter().map(|(database, _)| database).collect();
            return self
                .json(&json!({ "databases": rows, "saved": saved, "has_more": has_more, "warnings": warnings }));
        }
        for info in saved {
            self.warn_after_save(info);
        }
        for warning in warnings {
            self.line(format_args!("{warning}"));
        }
        if has_more {
            let n = found.len();
            self.line(format_args!(
                "{} {}",
                t!("cli.discover.showing", n = n, count = n.to_string()),
                t!("cli.discover.refine")
            ));
        }
        if found.is_empty() {
            if has_more {
                self.line(format_args!("{} {}", t!("cli.discover.incomplete_none"), t!("cli.discover.narrow")));
            } else {
                self.line(format_args!("{} {}", t!("cli.discover.none"), t!("cli.discover.try_another")));
            }
            return;
        }
        for &(d, owner) in found {
            let env = environment_word(d.environment);
            let auth = d.auth.label();
            let status = match (&d.saved_as, saved.iter().any(|s| s.name == d.alias)) {
                (Some(name), _) => self.paint(DIM, &t!("cli.saved_as", name = name)),
                (None, true) => self.paint(GREEN, &t!("cli.saved")),
                (None, false) => String::new(),
            };
            self.line(format_args!(
                "{}  {}  {:<10}  {}/{} ({}, {})  {}",
                self.paint(BOLD, &format!("{:<28}", d.alias)),
                self.paint(DIM, &format!("{:<11}", env)),
                owner.label(),
                d.server,
                if d.database.is_empty() { "—" } else { &d.database },
                d.location,
                auth,
                status
            ));
        }
        if !has_more && warnings.is_empty() && saved.is_empty() && found.iter().any(|(d, _)| d.saved_as.is_none()) {
            self.line("");
            self.line(self.paint(DIM, &t!("cli.discover.save_hint")));
        }
    }

    pub fn imported(
        &self,
        found: &[(&ImportCandidate, Engine)],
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
        self.text(self.format_imported_text(found, saved, skipped, dry_run));
        for info in saved {
            self.warn_after_save(info);
        }
    }

    pub(crate) fn format_imported_text(
        &self,
        found: &[(&ImportCandidate, Engine)],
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
        self.line(format_args!(
            "{} {}{}",
            self.paint(GREEN, "✓"),
            t!("cli.server.line", product = &server.product, database = &server.database),
            server.cloud.as_deref().map(|c| format!(" · {c}")).unwrap_or_default()
        ));
    }

    pub fn doctor(
        &self,
        info: &ConnectionInfo,
        server: ResolvedServer<'_>,
        locked: &[LockedCheck],
        acquisition: Option<&culprit_core::ProviderAcquisitionReport>,
    ) -> culprit_model::error::Result<()> {
        let engine = server.engine();
        let server = server.wire();
        if self.format == Format::Json {
            let server =
                culprit_model::present_json_value(server, culprit_model::AdvicePresentation::granted_for(engine))?;
            self.json(&json!({"connection":info,"server":server,"locked":locked,"provider_acquisition":acquisition}));
            return Ok(());
        }
        self.server_line(server);
        self.line(format_args!(
            "  {}{}",
            t!("cli.doctor.version", version = &server.version),
            server.edition.as_deref().map(|e| format!(" · {e}")).unwrap_or_default()
        ));
        if let Some(started) = &server.started_at {
            self.line(format_args!("  {}", t!("cli.doctor.counters_since", since = started)));
        }
        self.line("");
        for cap in &server.capabilities {
            self.line(format_args!("  {} {}", self.paint(GREEN, "✓"), cap.label_for_in(engine)));
        }
        for m in &server.missing {
            self.line(format_args!("  {} {} — {}", self.paint(RED, "✗"), m.capability.label_for_in(engine), m.reason));
            if let Some(fix) = m.present_fix(culprit_model::AdviceDisclosure::Granted, engine.spec())? {
                self.line(format_args!("    {}", self.paint(DIM, &fix.replace('\n', "\n    "))));
            }
        }
        if !locked.is_empty() {
            self.line("");
            self.line(self.paint(BOLD, &t!("cli.doctor.locked")));
            for l in locked {
                let needs: Vec<String> = l.missing.iter().map(|c| c.label_for_in(engine)).collect();
                self.line(format_args!(
                    "  {}",
                    t!("cli.doctor.needs", check = &l.check.title, needs = format::list(&needs))
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn current_acquisition(&self, report: &culprit_core::ProviderAcquisitionReport) {
        if self.format != Format::Json {
            self.line(format_args!("{}", culprit_workspace::presentation::native::provider_acquisition_brief(report)));
        }
    }
    pub(crate) fn observed_probe(
        &self,
        attempt: &culprit_core::ObservedProbeAttempt,
        roster: &culprit_model::Roster,
    ) -> culprit_model::error::Result<()> {
        if self.format == Format::Json {
            self.json(&culprit_workspace::present_probe_attempt(attempt, roster)?);
            return Ok(());
        }
        if let culprit_model::reports::provider_acquisition::ProbeOutcome::Connected { server } = &attempt.outcome {
            self.server_line(server);
        }
        self.current_acquisition(&attempt.acquisition);
        Ok(())
    }
    pub(crate) fn acquisition_failure(
        &self,
        summary: &culprit_core::ProviderAcquisitionReport,
        error: &culprit_model::error::Error,
    ) {
        if self.format == Format::Json {
            self.json(&json!({"error":error,"provider_acquisition":summary}));
        } else {
            self.line(format_args!("{}", culprit_workspace::presentation::native::provider_acquisition_brief(summary)));
        }
    }
    pub fn scan(
        &self,
        admitted: &culprit_core::ResolvedReport<'_>,
        full: bool,
        dir: &Path,
    ) -> culprit_model::error::Result<()> {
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
            Format::Md => self.text(markdown_report(report)),
            Format::Text => {
                self.scan_text(report, full, &path);
            }
        }
        Ok(())
    }

    fn scan_text(&self, report: &Report, full: bool, path: &Path) {
        let s = &report.snapshot;
        self.line(format_args!(
            "{}",
            t!(
                "cli.scan.line",
                connection = self.paint(BOLD, &s.connection),
                product = &s.server.product,
                database = &s.server.database,
                duration = format::duration(s.duration_ms)
            )
        ));
        if let Some(w) = &s.workload {
            let time = match w.per_day_measured(w.total_time_ms) {
                Some(rate) => t!("cli.scan.time_per_day", time = format::duration(rate)),
                None => t!("cli.scan.time_over", time = format::duration(w.total_time_ms), window = w.window_phrase()),
            };
            let queries = t!(
                "cli.scan.queries",
                n = w.query_count,
                count = format::count(w.query_count),
                source = w.source_name()
            );
            self.line(self.paint(DIM, &format!("{queries} · {time}")));
        }
        self.line("");
        self.findings_text(
            report,
            &culprit_workspace::presentation::findings::select(report, None, Severity::Low).collect::<Vec<_>>(),
            ReportTarget::Saved(&s.connection),
        );
        for section in ReportSections::prepared(&report.sections).iter() {
            self.line(format_args!("\n{}", section.text()));
        }
        for text in culprit_workspace::presentation::native::scan_text(&report.sections, full) {
            self.line(format_args!("\n{text}"));
        }
        if !s.notes.is_empty() {
            self.line("");
            for n in &s.notes {
                self.line(format_args!("{} {}", self.paint(YELLOW, "!"), n.message));
            }
        }
        self.line("");
        self.line(self.paint(DIM, &t!("cli.scan.saved", path = path.display().to_string())));
    }

    pub fn findings(
        &self,
        report: &culprit_core::ResolvedReport<'_>,
        min: Severity,
        target: ReportTarget<'_>,
    ) -> culprit_model::error::Result<()> {
        self.findings_published(report, &disclosure::report(report)?, min, target)
    }

    fn findings_published(
        &self,
        admitted: &culprit_core::ResolvedReport<'_>,
        report: &Report,
        min: Severity,
        target: ReportTarget<'_>,
    ) -> culprit_model::error::Result<()> {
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
            self.text(markdown_report_with(report, &list));
            return Ok(());
        }
        self.findings_text(report, &list, target);
        Ok(())
    }

    fn findings_text(&self, report: &Report, list: &[&Finding], target: ReportTarget<'_>) {
        self.line(self.paint(BOLD, &report.summary.headline));
        self.line("");
        // Findings whose queries stopped running come last, under their own heading: likely fixed or changed by a deploy.
        let (active, stopped): (Vec<&Finding>, Vec<&Finding>) = list.iter().partition(|f| f.is_actionable());
        for (i, f) in active.iter().enumerate() {
            self.line(format_args!(
                "{:>3}  {}  {}  {}",
                i + 1,
                self.severity_mark(f.severity),
                f.title,
                self.paint(DIM, &format!("· {}", f.impact.label))
            ));
            self.line(format_args!("       {}", self.paint(DIM, &f.id)));
        }
        if !stopped.is_empty() {
            self.line("");
            self.line(self.paint(BOLD, &t!("cli.findings.history", count = stopped.len().to_string())));
            for (i, f) in stopped.iter().enumerate() {
                self.line(format_args!(
                    "{:>3}  {}  {}",
                    active.len() + i + 1,
                    self.paint(DIM, "○"),
                    self.paint(DIM, &f.title)
                ));
                self.line(format_args!("       {}", self.paint(DIM, &f.id)));
            }
        }
        let list: Vec<&Finding> = active.iter().chain(stopped.iter()).copied().collect();
        if let Some(more) = unlisted_findings(&report.assessments) {
            self.line(format_args!("\n{more}"));
        }
        if !report.assessments.is_empty() {
            let counts = culprit_model::check_evidence::assessment_counts(&report.assessments);
            let coverage = format!(
                "{} {}",
                t!("cli.findings.coverage", assessed = counts.assessed, limited = counts.limited),
                t!("cli.findings.coverage_json")
            );
            self.line(format_args!("\n{}", self.paint(DIM, &coverage)));
        }
        for closed in &report.snapshot.closed {
            self.line("");
            self.line(format_args!("{} {}", self.paint(YELLOW, "!"), closed.message().render()));
        }
        if !report.locked.is_empty() {
            self.line("");
            let names: Vec<String> = report.locked.iter().map(|l| l.check.title.clone()).collect();
            let n = names.len();
            let mut message = t!("cli.findings.locked", n = n, count = n.to_string(), names = format::list(&names));
            if let Some(alias) = target.saved_word() {
                message.push(' ');
                message.push_str(&t!("cli.findings.see_doctor", connection = alias));
            }
            self.line(format_args!("{} {message}", self.paint(YELLOW, "!")));
        }
        if let Some(command) = list.first().and_then(|first| target.show(&first.id)) {
            self.line("");
            self.line(self.paint(DIM, &t!("cli.next", command = command)));
        }
    }

    /// The finding at `index`, as the report publishes it.
    pub fn show_in(
        &self,
        admitted: &culprit_core::ResolvedReport<'_>,
        index: usize,
    ) -> culprit_model::error::Result<()> {
        let policy = SqlDisclosure::redacted(admitted.snapshot().engine());
        let published = records::published(admitted, policy)?;
        let finding = &published.findings[index];
        let brief = records::brief(&published, finding)?;
        if self.format == Format::Json {
            let workload = published.snapshot.workload.as_ref();
            let queries = finding
                .queries
                .iter()
                .filter_map(|named| workload?.query(&named.id))
                .map(|query| records::query(&published, query, QueryDetail::Whole))
                .collect::<culprit_model::error::Result<Vec<_>>>()?;
            let workload = records::workload(&published);
            let finding = culprit_model::present_json_value(finding, policy.advice_presentation())?;
            self.json(&json!({ "finding": finding, "workload": workload, "queries": queries, "brief": brief }));
        } else {
            self.text(format_args!("{brief}"));
        }
        Ok(())
    }

    pub fn top_in(
        &self,
        admitted: &culprit_core::ResolvedReport<'_>,
        by: QueryOrder,
        limit: usize,
    ) -> culprit_model::error::Result<()> {
        if self.format == Format::Json {
            let published = records::published(admitted, SqlDisclosure::redacted(admitted.snapshot().engine()))?;
            self.json(&records::top_queries(&published, by, limit, QueryDetail::Whole)?);
            return Ok(());
        }
        let report = admitted.wire();
        let Some(w) = &report.snapshot.workload else {
            let why = report.summary.no_workload.clone().unwrap_or_else(|| t!("cli.top.no_history"));
            self.line(format_args!("{why}"));
            return Ok(());
        };
        let queries = by.ranked(w, limit);
        let daily_hours = w.measurement_hours().filter(|hours| *hours >= culprit_model::workload::PER_DAY_MIN_HOURS);
        // On a source of running totals, what Culprit's scans measured of the statements they did, as every surface
        // states it; the source's totals for the rest.
        let scans = queries.iter().filter_map(|q| w.scans_of(q)).max_by(|a, b| a.hours.total_cmp(&b.hours));
        let header = match (&scans, daily_hours) {
            (Some(s), _) => t!("cli.top.header_scans", source = w.source_name(), scans = s.phrase()),
            (None, None) => t!("cli.top.header_short", source = w.source_name(), window = w.window_phrase()),
            (None, Some(hours)) => {
                t!("cli.top.header", source = w.source_name(), span = format::duration(hours * 3_600_000.0))
            }
        };
        self.line(self.paint(DIM, &header));
        for q in queries {
            let policy = SqlDisclosure::redacted(admitted.snapshot().engine());
            let preview =
                culprit_workspace::presentation::statement::bounded_template(&policy.sql(&q.text), policy, 90);
            let short = preview.split_whitespace().collect::<Vec<_>>().join(" ");
            // A burst, or fewer runs than days, has no rate a day: when it ran is said after the statement.
            let burst = w.cadence(q).is_burst();
            let runs = w
                .cost_of(q)
                .runs_per_day
                .or_else(|| (daily_hours.is_none() && !burst && w.scans_of(q).is_none()).then_some(q.executions));
            let ran =
                if runs.is_none() { self.paint(DIM, &format!("  ({})", w.how_often_of(q))) } else { String::new() };
            self.line(format_args!(
                "{:>5}  {:>8}  {:>9}  {}  {}{ran}",
                format::percent(w.statement_share(q)),
                runs.map_or_else(|| "—".to_string(), format::count),
                format::duration(w.statement_mean_ms(q)),
                self.paint(DIM, &format!("{:<8}", q.id)),
                short
            ));
        }
        Ok(())
    }

    pub fn sources(&self, engines: &[(culprit_model::Engine, &[culprit_model::coverage::Source])]) {
        if self.format == Format::Json {
            let by_engine: serde_json::Map<String, Value> =
                engines.iter().map(|(e, s)| (e.id().to_string(), json!(s))).collect();
            return self.json(&Value::Object(by_engine));
        }
        for (engine, sources) in engines.iter().filter(|(_, s)| !s.is_empty()) {
            self.line(self.paint(BOLD, engine.label()));
            for s in *sources {
                let delivers: Vec<String> = s.delivers.iter().map(|c| c.label_for_in(*engine)).collect();
                self.line(format_args!(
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
                ));
            }
        }
    }

    pub fn checks_in(&self, checks: &[CheckInfo], roster: &culprit_model::Roster) -> culprit_model::error::Result<()> {
        let admitted = checks
            .iter()
            .map(|check| {
                check.engines.iter().map(|id| roster.require(id)).collect::<culprit_model::error::Result<Vec<_>>>()
            })
            .collect::<culprit_model::error::Result<Vec<_>>>()?;
        if self.format == Format::Json {
            self.json(&json!(checks));
            return Ok(());
        }
        for (c, engines) in checks.iter().zip(admitted) {
            let engines: Vec<&str> = engines
                .iter()
                .map(|engine| engine.spec().connection.display.check_family.unwrap_or_else(|| engine.label()))
                .collect();
            self.line(format_args!("{}  {}", self.paint(BOLD, &format!("{:<16}", c.id.as_str())), c.title));
            self.line(format_args!(
                "{}",
                self.paint(DIM, &format!("{:<18}{} · {}", "", engines.join(", "), c.description))
            ));
        }
        Ok(())
    }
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
            when = culprit_model::changes::dated_time(&s.taken_at)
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
    if let Some(more) = unlisted_findings(&report.assessments) {
        out.push_str(&format!("\n{more}\n"));
    }
    for closed in &report.snapshot.closed {
        out.push_str(&format!("\n{}\n", closed.message().render()));
    }
    out.push_str(&culprit_workspace::presentation::native::scan_markdown(&report.sections));
    for section in ReportSections::prepared(&report.sections).iter() {
        out.push('\n');
        out.push_str(&section.markdown());
    }
    out
}

/// When a connection was last scanned and what that found. "Never" only when nothing says otherwise.
pub(crate) fn last_scan(connection: &ConnectionInfo) -> String {
    match (&connection.last_report, &connection.last_report_error) {
        (Some(report), _) => {
            let when = age(&report.taken_at).unwrap_or_else(|| report.taken_at.clone());
            let n = report.opportunities;
            t!("cli.connections.scanned", n = n, count = n.to_string(), when = when)
        }
        (None, Some(why)) => why.clone(),
        (None, None) => t!("cli.connections.never_scanned"),
    }
}

/// Use the admitted owner's branding for the recorded server product when it distinguishes one.
pub(super) fn engine_name(c: &ConnectionInfo, owner: Engine) -> &'static str {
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
