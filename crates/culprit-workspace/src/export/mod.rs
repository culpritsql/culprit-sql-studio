//! Native sharing for findings/reports. Pure plan/diff formatting is owned by culprit-plans.
mod html;
mod markdown;
use crate::presentation::mask::{IdentityMasker, mask_finding_id_for_redaction};
use culprit_core::{Finding, Report, ResolvedSnapshot};
pub use culprit_model::plan::export::{ExportFile, ExportFormat, ExportNote, ExportOptions};
use culprit_model::{Severity, error::Result, finding::Confidence, t};
pub use culprit_plans::export::{file_stem, native_extension};
pub(crate) use culprit_plans::export::{node_label_for_grammar, rows_phrase};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::PlanView;
pub use html::{finding_html_in, report_html_in};
pub(crate) use markdown::finding_detail_shared_in;
pub use markdown::{finding_detail_in, finding_markdown_in, report_markdown_in, verification_markdown};
use std::borrow::Cow;

struct ReportExport<'a> {
    report: &'a Report,
    identities: Option<IdentityMasker<'a>>,
    snapshot: ResolvedSnapshot<'a>,
    options: &'a ExportOptions,
}

impl<'a> ReportExport<'a> {
    fn new(report: &'a Report, snapshot: ResolvedSnapshot<'a>, options: &'a ExportOptions) -> Result<Self> {
        if options.redact {
            crate::analysis::validate_export_input(report, snapshot.roster())?;
        }
        let identities = options.redact.then(|| IdentityMasker::for_report(report));
        Ok(Self { report, identities, snapshot, options })
    }

    fn finding_id(&self, finding: &Finding) -> String {
        match &self.identities {
            Some(masker) => mask_finding_id_for_redaction(finding, masker),
            None => finding.id.to_string(),
        }
    }

    fn finding<'f>(&self, finding: &'f Finding) -> Result<Cow<'f, Finding>> {
        if self.options.redact {
            culprit_core::redact::redact_finding_in(finding, &self.snapshot).map(Cow::Owned)
        } else {
            Ok(Cow::Borrowed(finding))
        }
    }

    fn plan_view<'p>(&self, plan: &'p Plan) -> Result<PlanView<'p>> {
        PlanView::resolve(plan, self.snapshot.roster()).map_err(Into::into)
    }

    fn prepare_plan<'p>(&self, plan: &'p Plan) -> Result<Cow<'p, Plan>> {
        let view = self.plan_view(plan)?;
        Ok(if self.options.redact {
            Cow::Owned(culprit_plans::redact_plan_in(view.wire(), crate::plan_io::scope(self.snapshot.roster()))?)
        } else {
            Cow::Borrowed(plan)
        })
    }

    fn fix_sql(&self, sql: &culprit_model::SuggestedSql) -> Result<String> {
        let engine = self.snapshot.engine();
        let target = if self.options.redact {
            culprit_model::AdvicePresentation::redacted_for(engine)
        } else {
            culprit_model::AdvicePresentation::granted_for(engine)
        };
        target.present_suggested(sql)
    }

    fn sql_text(&self, sql: &str) -> String {
        culprit_plans::export::sql_text_for_grammar(sql, self.snapshot.engine().grammar(), self.options)
    }

    fn label(&self) -> &'static str {
        self.snapshot.server().name()
    }
}

pub(crate) fn finding_file_in(
    report: &culprit_core::ResolvedReport<'_>,
    finding: &Finding,
    format: ExportFormat,
    options: &ExportOptions,
) -> Result<ExportFile> {
    let export = ReportExport::new(report.wire(), *report.snapshot(), options)?;
    let stem = if options.redact {
        // A filename may use a registered check identifier, never an arbitrary saved label.
        if culprit_core::analysis::is_builtin_check_id(&finding.check)
            && finding.id.split_once(':').is_some_and(|(check, _)| finding.check == check)
            && report.wire().findings.iter().any(|member| member.id == finding.id && member.check == finding.check)
        {
            file_stem(&finding.check)
        } else {
            "finding".into()
        }
    } else {
        file_stem(&finding.title)
    };
    Ok(match format {
        ExportFormat::Html => {
            ExportFile { name: format!("{stem}.html"), contents: html::finding_page(export, finding)?, format }
        }
        _ => ExportFile {
            name: format!("{stem}.md"),
            contents: markdown::finding_document(export, finding)?,
            format: ExportFormat::Markdown,
        },
    })
}

fn finding_no_share_reason(
    export: &ReportExport<'_>,
    node: &culprit_model::plan::PlanNode,
    query: &culprit_core::QueryStat,
) -> Option<String> {
    let snapshot = export.snapshot;
    let view = PlanView::resolve(query.plan.as_ref()?, snapshot.roster()).ok()?;
    let runs = culprit_core::analysis::plan_runs::WorkloadPlan::open(view, snapshot, query)?;
    culprit_plans::export::workload_finding_no_share_reason_in(
        culprit_core::analysis::plan_presentation::PlanInput::from_view(runs.view()).portable(),
        runs.context(),
        node.id,
        export.options.redact,
    )
}

fn severity_id(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn confidence_id(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    }
}

fn finding_line(export: &ReportExport<'_>, finding: &Finding, impact: String) -> String {
    let has_impact = if impact.is_empty() { "no" } else { "yes" };
    t!(
        "engine.export.finding_line",
        has_impact = has_impact,
        impact = impact,
        actionability = finding.actionability.label(),
        severity = severity_id(finding.severity),
        confidence = confidence_id(finding.confidence),
        server = server_line(export)
    )
}

pub(crate) fn stats_line(workload: &culprit_core::Workload, q: &culprit_core::QueryStat) -> String {
    let cost = workload.cost_of(q);
    // One run or two far apart: what they took, never an average that hides it (`QueryStat::few_runs`).
    let share = culprit_model::format::percent(cost.share);
    match (q.few_runs_took(), cost.totals) {
        (None, None) => t!(
            "engine.export.stats.average",
            share = share,
            runs = cost.runs,
            mean = culprit_model::format::duration(cost.mean_ms)
        ),
        (None, Some(totals)) => t!(
            "engine.export.stats.average_totals",
            share = share,
            runs = cost.runs,
            mean = culprit_model::format::duration(cost.mean_ms),
            totals = totals
        ),
        (Some(took), None) => t!("engine.export.stats.took", share = share, runs = cost.runs, took = took),
        (Some(took), Some(totals)) => {
            t!("engine.export.stats.took_totals", share = share, runs = cost.runs, took = took, totals = totals)
        }
    }
}

pub(crate) fn exported_at() -> String {
    chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string()
}

fn server_line(export: &ReportExport<'_>) -> String {
    let snapshot = &export.report.snapshot;
    let product = if export.options.redact {
        crate::presentation::disclosure::sanitize_product_label(&snapshot.server.product, export.snapshot.engine())
    } else {
        snapshot.server.product.clone()
    };
    t!("engine.export.server_line", product = &product, environment = snapshot.environment.as_str())
}

/// Render a finding as Markdown at an explicit publication boundary (`policy` and `masker`), avoiding full
/// shared-report reanalysis when `!policy.allows_original()` (`D7`).
pub fn finding_markdown_at_publication(
    report: &culprit_core::ResolvedReport<'_>,
    original: &Finding,
    policy: culprit_model::disclosure::SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> Result<String> {
    use crate::presentation::findings::{self, FixSql};
    use culprit_plans::export::markdown::{code, fence, footer, text};
    use std::fmt::Write as _;

    let policy = crate::presentation::disclosure::policy_for(report, policy);
    if policy.allows_original() {
        let options = ExportOptions { redact: false, notes: Vec::new() };
        return finding_markdown_in(report, original, &options);
    }

    let mut finding = original.clone();
    findings::project_with(&mut finding, policy, FixSql::Unproven, masker)?;
    let mut out = String::new();
    let _ = writeln!(out, "## {}\n", text(&finding.title));
    let severity = match finding.severity {
        Severity::Low => t!("cli.severity.low"),
        Severity::Medium => t!("cli.severity.medium"),
        Severity::High => t!("cli.severity.high"),
    };
    let _ = writeln!(out, "{} · {}\n", severity, finding.actionability.label());
    let _ = writeln!(out, "{}\n", text(&finding.summary));
    for metric in &finding.metrics {
        let _ = writeln!(
            out,
            "- {}: **{}**",
            text(&metric.label),
            text(&culprit_core::analysis::metric_text_in(metric, report.snapshot().policies()))
        );
    }
    out.push('\n');
    if let Some(workload) = &report.snapshot().wire().workload {
        for query in finding.queries.iter().filter_map(|link| workload.query(&link.id)).take(3) {
            let _ = writeln!(out, "**{}**\n", t!("engine.export.query", id = code(&query.id)));
            fence(&mut out, "sql", &policy.sql(&query.text));
        }
    }
    if let Some(fix) = &finding.fix {
        let _ = writeln!(out, "**{}** {}\n", t!("engine.export.md.fix"), text(&fix.summary));
        if let Some(sql) = &fix.sql {
            fence(&mut out, "sql", &policy.present_suggested(sql)?);
        }
    }
    if !finding.verify.is_empty() {
        let _ = writeln!(out, "**{}**\n", t!("engine.export.how_to_verify"));
        for (index, step) in finding.verify.iter().enumerate() {
            let _ = writeln!(out, "{}. {}", index + 1, text(step));
        }
    }
    if !finding.caveats.is_empty() {
        let _ = writeln!(out, "**{}**\n", t!("engine.export.before_you_act"));
        for caveat in &finding.caveats {
            let _ = writeln!(out, "- {}", text(caveat));
        }
    }
    footer(&mut out, Some(&finding.id), &exported_at());
    Ok(out)
}

#[cfg(test)]
mod tests;
