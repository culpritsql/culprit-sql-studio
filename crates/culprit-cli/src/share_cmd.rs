//! `culprit verify` (did the fix work?) and `culprit export` (share a finding or a whole scan as Markdown or HTML).

use std::io::IsTerminal;
use std::path::PathBuf;

use clap::Args;
use culprit_model::reports::verification::{Verification, VerifyStatus};
use culprit_model::{
    error::{Error, Result},
    t,
};
use culprit_workspace::Workspace;
use culprit_workspace::export::{self, ExportFile, ExportFormat, ExportOptions};
use culprit_workspace::presentation::disclosed::Disclosed;

use crate::output::{Format, Out};

#[derive(Args)]
pub struct VerifyArgs {
    pub connection: String,
    /// Finding ids to check (from `culprit findings`). Omit to check every finding of the latest scan.
    pub ids: Vec<String>,
    /// Keep unredacted finding text and impact labels in shared Markdown or JSON output (redacted by default).
    #[arg(long)]
    pub no_redact: bool,
}

#[derive(Args)]
pub struct DigestArgs {
    /// The saved connection whose latest scan to digest, compared with the scan before it.
    pub connection: Option<String>,
    /// A report or snapshot file to digest instead (`culprit scan <name> --json --full > report.json`).
    #[arg(long)]
    pub report: Option<PathBuf>,
    /// What to compare with, when it isn't in this machine's history: the previous digest (what CI should keep between
    /// runs: no statement text or parameter values), or a previous report or snapshot.
    #[arg(long)]
    pub since: Option<PathBuf>,
    /// How many findings, index suggestions and deadlock patterns each list holds at most.
    #[arg(long, default_value_t = 5)]
    pub top: usize,
    /// How many of the queries that used the most database time to list; 0 leaves them out.
    #[arg(long, default_value_t = 5)]
    pub top_queries: usize,
}

#[derive(Args)]
pub struct ExportArgs {
    pub connection: String,
    /// One finding by id; omit for every finding of the latest scan.
    #[arg(long)]
    pub finding: Option<String>,
    /// A self-contained HTML page instead of Markdown.
    #[arg(long)]
    pub html: bool,
    /// Keep literal values in query text and predicates (they're replaced with ? by default).
    #[arg(long)]
    pub no_redact: bool,
    /// Write to this file instead of standard output.
    #[arg(long, short = 'o')]
    pub out: Option<PathBuf>,
}

/// Always JSON: the digest is data for a consumer (a pipeline, a bot) that decides how to show it.
pub fn digest(ws: &Workspace, args: DigestArgs, out: &Out) -> Result<u8> {
    let digest = ws.reports().digest_json(culprit_workspace::DigestOptions {
        name: args.connection.as_deref(),
        report: args.report.as_deref(),
        since: args.since.as_deref(),
        top: args.top,
        top_queries: args.top_queries,
    })?;
    out.value(&digest);
    Ok(0)
}

impl VerifyArgs {
    fn redact(&self, format: Format) -> bool {
        format != Format::Text && !self.no_redact
    }
}

pub(crate) async fn verification_for_output(ws: &Workspace, args: &VerifyArgs, format: Format) -> Result<Verification> {
    let options = culprit_workspace::VerifyOptions { finding_ids: &args.ids, ..Default::default() };
    if args.redact(format) {
        ws.verify_redacted(&args.connection, options).await
    } else {
        ws.verify(&args.connection, options).await
    }
}

/// Re-scan and report each finding as fixed, still present or can't tell, plus new findings.
/// Return the findings exit code if a finding you asked about is still present.
pub async fn verify(ws: &Workspace, args: VerifyArgs, out: &Out) -> Result<u8> {
    if out.format() == Format::Text {
        eprintln!("{}", t!("cli.verify.rescanning", connection = &args.connection));
    }
    let v = verification_for_output(ws, &args, out.format()).await?;
    match out.format() {
        Format::Json | Format::Sarif => {
            out.value(&serde_json::to_value(&v).map_err(|e| Error::internal(e.to_string()))?)
        }
        Format::Md => {
            // Workspace already masked it, when asked, with the names of the scans it compared.
            let rendered = export::verification_markdown(&v, &ExportOptions::of_masked(Vec::new()));
            out.text(format_args!("{rendered}"));
        }
        Format::Text => {
            let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            let paint =
                |code: &str, text: &str| if color { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() };
            out.line(format_args!("{}", paint("1", &v.summary)));
            for f in v.findings.iter().chain(v.new_findings.iter()) {
                let (mark, code) = match f.status {
                    VerifyStatus::Fixed => (format!("✓ {:<7}", t!("cli.verify.fixed")), "32"),
                    VerifyStatus::StillPresent => (format!("• {:<7}", t!("cli.verify.still")), "33"),
                    VerifyStatus::Unknown => (format!("? {:<7}", t!("cli.verify.unknown")), "2"),
                    VerifyStatus::New => (format!("+ {:<7}", t!("cli.verify.new")), "36"),
                };
                let impact = match (&f.before, &f.after) {
                    (Some(b), Some(a)) if b != a => format!("  {b} → {a}"),
                    (Some(b), None) => format!("  {}", t!("engine.export.verify.was", before = b)),
                    (_, Some(a)) => format!("  {a}"),
                    _ => String::new(),
                };
                out.line(format_args!("  {} {}{}", paint(code, &mark), f.title, paint("2", &impact)));
                if let Some(note) = &f.note {
                    out.line(format_args!("              {}", paint("2", note)));
                }
            }
            let (before, after) = culprit_model::changes::range_times(&v.before_taken_at, &v.after_taken_at);
            out.line(format_args!("{}", paint("2", &t!("cli.verify.scans", before = before, after = after))));
        }
    }
    Ok(verification_exit(&v, &args.ids))
}

fn verification_exit(verification: &Verification, requested: &[String]) -> u8 {
    // Comparison already resolved each selector and reports only those targets in findings.
    // The projected identifier can differ from the selector in either direction.
    if !requested.is_empty() && verification.findings.iter().any(|finding| finding.status == VerifyStatus::StillPresent)
    {
        crate::EXIT_FINDINGS
    } else {
        0
    }
}

#[cfg(test)]
#[test]
fn targeted_verify_uses_the_same_findings_exit_as_scan_and_lint() {
    let mut verified = verification_fixture();
    let selector = vec!["missing-index:public-selector".into()];
    assert_eq!(verification_exit(&verified, &selector), 0);
    verified.findings[0].status = VerifyStatus::StillPresent;
    assert_eq!(verification_exit(&verified, &selector), 3);
    assert_eq!(verification_exit(&verified, &[]), 0);
}

#[cfg(test)]
fn verification_fixture() -> Verification {
    use culprit_model::i18n::ReportText;
    Verification {
        connection: "shop".into(),
        before_report_id: Some("canary-before-report-id".into()),
        after_report_id: Some("canary-after-report-id".into()),
        before_taken_at: "CANARY_BAD_BEFORE_TIME".into(),
        after_taken_at: "2026-10-11T14:00:00Z".into(),
        summary: ReportText::display_only("POISONED_VERIFY_SUMMARY_CANARY"),
        findings: vec![culprit_model::reports::verification::VerifiedFinding {
            id: "missing-index:canary_db.shop.orders(secret_col)".into(),
            title: ReportText::display_only("CANARY_FIXED_TITLE"),
            status: VerifyStatus::Fixed,
            before: Some(ReportText::display_only("CANARY_BEFORE_IMPACT")),
            after: None,
            note: None,
        }],
        new_findings: Vec::new(),
    }
}

#[cfg(test)]
#[test]
fn verify_json_names_its_scans_and_withholds_untrusted_words_unless_no_redact() {
    let mut disclosed = verification_fixture();
    let masker = culprit_workspace::presentation::mask::IdentityMasker::unstamped();
    culprit_workspace::presentation::disclosure::redact_verification(&mut disclosed, None, &masker);
    assert_eq!(disclosed.before_report_id.as_deref(), Some("canary-before-report-id"));
    assert_eq!(disclosed.after_report_id.as_deref(), Some("canary-after-report-id"));
    assert_eq!(disclosed.findings[0].id, "[unknown]");
    assert_eq!(disclosed.before_taken_at, "…");
    assert_eq!(disclosed.after_taken_at, "2026-10-11T14:00:00Z");
    let redacted_args = VerifyArgs { connection: "shop".into(), ids: Vec::new(), no_redact: false };
    for format in [Format::Json, Format::Sarif, Format::Md] {
        assert!(redacted_args.redact(format));
    }
    assert!(!redacted_args.redact(Format::Text));
    let json = serde_json::to_string(&disclosed).unwrap();
    assert!(!json.contains("CANARY_FIXED_TITLE"), "{json}");
    assert!(!json.contains("CANARY_BAD_BEFORE_TIME"), "{json}");

    let granted = VerifyArgs { connection: "shop".into(), ids: Vec::new(), no_redact: true };
    assert!(!granted.redact(Format::Json));
    let raw = verification_fixture();
    assert_eq!(raw.before_report_id.as_deref(), Some("canary-before-report-id"));
    assert_eq!(raw.after_report_id.as_deref(), Some("canary-after-report-id"));
    assert_eq!(raw.findings[0].id, "missing-index:canary_db.shop.orders(secret_col)");
    assert_eq!(raw.findings[0].title, "CANARY_FIXED_TITLE");
    assert_eq!(raw.summary, "POISONED_VERIFY_SUMMARY_CANARY");
    assert_eq!(raw.before_taken_at, "CANARY_BAD_BEFORE_TIME");
}

/// A finding or the whole latest scan as Markdown (for a PR) or one self-contained HTML page.
pub fn export(ws: &Workspace, args: ExportArgs, out: &Out) -> Result<u8> {
    let options = if args.no_redact { ExportOptions::for_local_reader() } else { ExportOptions::default() };
    let format = if args.html { ExportFormat::Html } else { ExportFormat::Markdown };
    let file = match &args.finding {
        Some(id) => ws.reports().export_finding(&args.connection, Default::default(), id, format, &options)?,
        None => ws.reports().export_report(&args.connection, format, &options)?,
    };
    write_file(&file, args.out.as_ref(), args.no_redact, out)
}

/// Write an export to `path`, or to standard output.
pub fn write_file(file: &Disclosed<ExportFile>, path: Option<&PathBuf>, private: bool, out: &Out) -> Result<u8> {
    match path {
        Some(path) => {
            culprit_admission::durable_fs::replace_user_file(path, file.contents.as_bytes(), private)
                .and_then(|replaced| replaced.sync_parent())
                .map_err(|e| crate::input::invalid_file(path, e))?;
            eprintln!("{}", t!("cli.wrote", path = path.display().to_string()));
        }
        None => out.document(|writer| {
            writer.write_all(file.contents.as_bytes())?;
            if !file.contents.ends_with('\n') {
                writeln!(writer)?;
            }
            Ok(())
        }),
    }
    Ok(0)
}
