//! Native sharing for findings/reports. Pure plan/diff formatting is owned by culprit-plans.
mod html;
mod markdown;
use crate::presentation::mask::{IdentityMasker, mask_finding_id_for_redaction};
pub use culprit_core::export::{ExportFile, ExportFormat, ExportNote, ExportOptions};
use culprit_core::{
    Confidence, Environment, Finding, Plan, Report, ResolvedSnapshot, Result, Severity, engines::PlanView, t,
};
pub use culprit_plans::export::{file_stem, native_extension};
pub(crate) use culprit_plans::export::{node_label_for_grammar, rows_phrase};
pub use html::{finding_html_in, report_html_in};
pub(crate) use markdown::finding_detail_shared_in;
pub use markdown::{finding_detail_in, finding_markdown_in, report_markdown_in, verification_markdown};
use std::borrow::Cow;

fn keep_rechecked_fix(mut redacted: Finding, rechecked: Option<&Finding>) -> Finding {
    // Rechecked fixes were generated from already redacted evidence. Keep their safe SQL constants and syntax;
    // masking them again would turn executable settings and diagnostic scripts into placeholder SQL.
    // A plugin finding the recheck cannot reproduce retains the full fallback redaction, including its fix SQL.
    if let Some(source) = rechecked
        && let (Some(fix), Some(original)) = (&mut redacted.fix, &source.fix)
    {
        fix.sql = original.sql.clone();
    }
    redacted
}

struct ReportExport<'a> {
    report: &'a Report,
    shared: Option<Report>,
    identities: Option<IdentityMasker<'a>>,
    snapshot: ResolvedSnapshot<'a>,
    options: &'a ExportOptions,
}

impl<'a> ReportExport<'a> {
    fn new(report: &'a Report, snapshot: ResolvedSnapshot<'a>, options: &'a ExportOptions) -> Result<Self> {
        let shared = if options.redact {
            Some(crate::analysis::shared_in(
                report.clone().into(),
                &[],
                snapshot.roster(),
                snapshot.roster().require(&report.analysis_input().server.engine)?,
            )?)
        } else {
            None
        };
        let identities = options.redact.then(|| IdentityMasker::for_report(report));
        Ok(Self { report, shared, identities, snapshot, options })
    }

    fn published_report(&self) -> &Report {
        self.shared.as_ref().unwrap_or(self.report)
    }

    fn finding_id(&self, finding: &Finding) -> String {
        match &self.identities {
            Some(masker) => mask_finding_id_for_redaction(finding, masker),
            None => finding.id.to_string(),
        }
    }

    fn finding<'f>(&self, finding: &'f Finding) -> Result<Cow<'f, Finding>> {
        let Some(shared) = &self.shared else { return Ok(Cow::Borrowed(finding)) };
        let rechecked = shared.findings.iter().find(|f| f.id == finding.id);
        let redacted = culprit_core::redact::redact_finding_in(rechecked.unwrap_or(finding), &self.snapshot)?;
        Ok(Cow::Owned(keep_rechecked_fix(redacted, rechecked)))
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
        // The built-in recheck establishes the producer independently of the saved check field.
        export
            .shared
            .as_ref()
            .and_then(|report| report.findings.iter().find(|f| f.id == finding.id && f.check == finding.check))
            .map_or_else(|| "finding".into(), |finding| file_stem(&finding.check))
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
    node: &culprit_core::PlanNode,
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

fn environment_id(environment: Environment) -> String {
    format!("{environment:?}").to_lowercase()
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
    let share = culprit_core::format::percent(cost.share);
    match (q.few_runs_took(), cost.totals) {
        (None, None) => t!(
            "engine.export.stats.average",
            share = share,
            runs = cost.runs,
            mean = culprit_core::format::duration(cost.mean_ms)
        ),
        (None, Some(totals)) => t!(
            "engine.export.stats.average_totals",
            share = share,
            runs = cost.runs,
            mean = culprit_core::format::duration(cost.mean_ms),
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
    let s = &export.published_report().snapshot;
    t!("engine.export.server_line", product = &s.server.product, environment = environment_id(s.environment))
}

#[cfg(test)]
mod tests;
