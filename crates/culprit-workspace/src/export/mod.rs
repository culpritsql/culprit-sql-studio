//! Native sharing for findings/reports. Pure plan/diff formatting is owned by culprit-plans.
mod html;
mod markdown;
pub use culprit_core::export::{ExportFile, ExportFormat, ExportNote, ExportOptions};
use culprit_core::{
    Confidence, Environment, Finding, Plan, Report, ResolvedSnapshot, Result, Severity, engines::PlanView, t,
};
use culprit_plans::PlanDiff;
pub use culprit_plans::export::{file_stem, format_plan_tree, native_extension, plan_native, shares_note};
pub(crate) use culprit_plans::export::{node_label, rows_phrase};
pub use html::{finding_html, finding_html_in, report_html, report_html_in};
#[cfg(test)]
pub(crate) use markdown::finding_detail_shared;
pub(crate) use markdown::finding_detail_shared_in;
pub use markdown::{
    finding_detail, finding_markdown, finding_markdown_in, report_markdown, report_markdown_in, verification_markdown,
};
use std::borrow::Cow;

pub(crate) fn shared_report(report: &Report) -> Report {
    crate::analysis::shared(report.clone().into(), &[])
}

pub(crate) fn shareable(report: &Report, shared: &Report, finding: &Finding) -> Finding {
    let engine = report.snapshot.server.engine;
    let rechecked = shared.findings.iter().find(|f| f.id == finding.id);
    let redacted = culprit_core::redact::redact_finding(rechecked.unwrap_or(finding), engine);
    keep_rechecked_fix(redacted, rechecked)
}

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
    snapshot: Option<ResolvedSnapshot<'a>>,
    options: &'a ExportOptions,
}

impl<'a> ReportExport<'a> {
    fn new(report: &'a Report, snapshot: Option<ResolvedSnapshot<'a>>, options: &'a ExportOptions) -> Result<Self> {
        let shared = if options.redact {
            Some(match snapshot {
                Some(snapshot) => crate::analysis::shared_in(
                    report.clone().into(),
                    &[],
                    snapshot.roster(),
                    snapshot.roster().require(&report.analysis_input().server.engine)?,
                )?,
                None => shared_report(report),
            })
        } else {
            None
        };
        Ok(Self { report, shared, snapshot, options })
    }

    fn finding<'f>(&self, finding: &'f Finding) -> Result<Cow<'f, Finding>> {
        let Some(shared) = &self.shared else { return Ok(Cow::Borrowed(finding)) };
        let Some(snapshot) = self.snapshot else {
            return Ok(Cow::Owned(shareable(self.report, shared, finding)));
        };
        let rechecked = shared.findings.iter().find(|f| f.id == finding.id);
        let redacted = culprit_core::redact::redact_finding_in(rechecked.unwrap_or(finding), &snapshot)?;
        Ok(Cow::Owned(keep_rechecked_fix(redacted, rechecked)))
    }

    fn plan_view<'p>(&self, plan: &'p Plan) -> Result<Option<PlanView<'p>>> {
        self.snapshot
            .map(|snapshot| PlanView::open(plan, snapshot.roster().require(&plan.engine)?.plan_policy()))
            .transpose()
    }

    fn prepare_plan<'p>(&self, plan: &'p Plan) -> Result<Cow<'p, Plan>> {
        if let Some(view) = self.plan_view(plan)? {
            Ok(if self.options.redact { Cow::Owned(culprit_plans::redact_plan_in(view)) } else { Cow::Borrowed(plan) })
        } else {
            Ok(culprit_plans::export::prepared(plan, self.options))
        }
    }

    fn sql_text(&self, sql: &str) -> String {
        match self.snapshot {
            Some(snapshot) if self.options.redact => {
                culprit_core::redact::redact_sql_for_grammar(sql.trim(), snapshot.engine().grammar())
            }
            _ => culprit_plans::export::sql_text(sql, self.report.snapshot.server.engine, self.options),
        }
    }

    fn label(&self) -> &'static str {
        self.snapshot.map_or_else(|| self.report.snapshot.server.name(), |snapshot| snapshot.server().name())
    }
}

pub(crate) fn finding_file_in(
    report: &culprit_core::ResolvedReport<'_>,
    finding: &Finding,
    format: ExportFormat,
    options: &ExportOptions,
) -> Result<ExportFile> {
    let export = ReportExport::new(report.wire(), Some(*report.snapshot()), options)?;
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
    plan: &Plan,
    node: &culprit_core::PlanNode,
    query: &culprit_core::QueryStat,
) -> Option<String> {
    let Some(snapshot) = export.snapshot else {
        return culprit_plans::export::finding_no_share_reason(plan, node, Some(query));
    };
    let view = PlanView::resolve(query.plan.as_ref()?, snapshot.roster()).ok()?;
    let runs = culprit_plans::insights::WorkloadPlan::open(view, snapshot, query)?;
    culprit_plans::export::workload_finding_no_share_reason_in(&runs, node.id, export.options.redact)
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

pub(crate) fn finding_line(report: &Report, finding: &Finding, impact: String) -> String {
    let has_impact = if impact.is_empty() { "no" } else { "yes" };
    t!(
        "engine.export.finding_line",
        has_impact = has_impact,
        impact = impact,
        actionability = finding.actionability.label(),
        severity = severity_id(finding.severity),
        confidence = confidence_id(finding.confidence),
        server = server_line(report)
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

pub(crate) fn server_line(report: &Report) -> String {
    let s = &report.snapshot;
    t!("engine.export.server_line", product = &s.server.product, environment = environment_id(s.environment))
}

/// Native callers resolve the export clock here; supplied plans use the shared pure renderer.
pub fn plan_html(plan: &Plan, title: &str, options: &ExportOptions) -> String {
    culprit_plans::export::plan_html(plan, title, options, &exported_at())
}
pub fn plan_markdown(plan: &Plan, title: &str, options: &ExportOptions) -> String {
    culprit_plans::export::plan_markdown(plan, title, options, &exported_at())
}
pub fn diff_html(a: &Plan, b: &Plan, diff: &PlanDiff, name_a: &str, name_b: &str, options: &ExportOptions) -> String {
    culprit_plans::export::diff_html(a, b, diff, name_a, name_b, options, &exported_at())
}
pub fn diff_markdown(
    a: &Plan,
    b: &Plan,
    diff: &PlanDiff,
    name_a: &str,
    name_b: &str,
    options: &ExportOptions,
) -> String {
    culprit_plans::export::diff_markdown(a, b, diff, name_a, name_b, options, &exported_at())
}

#[cfg(test)]
mod tests;
