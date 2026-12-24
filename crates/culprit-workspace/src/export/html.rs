//! Native finding/report pages reuse the pure escaped page/SVG primitives.
use super::markdown::metric_text;
use super::{ReportExport, exported_at, finding_line, node_label_for_grammar, rows_phrase, server_line, stats_line};
use culprit_core::{Finding, Report};
use culprit_model::check_evidence::unlisted_findings;
use culprit_model::plan::export::ExportOptions;
use culprit_model::{Severity, Unit, format, t};
use culprit_plans::export::html::{notes_html_for, page};
use culprit_plans::export::svg::{diagram_in, escape};
use std::collections::HashMap;
use std::fmt::Write;

fn severity(f: &Finding) -> &'static str {
    if !f.is_actionable() {
        return "low";
    }
    match f.severity {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn finding_body(
    out: &mut String,
    export: &ReportExport<'_>,
    finding: &Finding,
    level: &str,
    index: usize,
) -> culprit_model::error::Result<()> {
    let report = export.report;
    let s = &report.snapshot;
    let options = export.options;
    let public_id = &finding.id;
    let verify_after_rescan = culprit_core::analysis::gone_after_rescan(report, finding);
    let finding = &*export.finding(finding)?;
    let _ = write!(out, r#"<section class="finding"><{level}>{}</{level}>"#, escape(&finding.title));
    let _ = write!(
        out,
        r#"<p class="sub"><span class="sev {}"></span>{}</p>"#,
        severity(finding),
        escape(&finding_line(export, finding, finding.impact.label.clone()))
    );
    let _ = write!(out, "<p>{}</p>", escape(&finding.summary));
    if !finding.metrics.is_empty() {
        out.push_str(r#"<div class="metrics">"#);
        for m in &finding.metrics {
            if matches!(m.unit, Unit::Text) {
                let _ = write!(
                    out,
                    r#"<div class="fig metric-text"><div class="l">{}</div><div class="v">{}</div></div>"#,
                    escape(&m.label),
                    escape(&metric_text(m, export.snapshot.policies()))
                );
                continue;
            }
            let _ = write!(
                out,
                r#"<div class="fig"><div class="v">{}</div><div class="l">{}</div></div>"#,
                escape(&metric_text(m, export.snapshot.policies())),
                escape(&m.label)
            );
        }
        out.push_str("</div>");
    }
    let queries: Vec<_> =
        finding.queries.iter().filter_map(|r| s.workload.as_ref()?.query(&r.id).map(|q| (r, q))).take(3).collect();
    for (qi, (r, q)) in queries.iter().enumerate() {
        let w = s.workload.as_ref().expect("filtered on workload");
        let _ = write!(
            out,
            r#"<h2>{}</h2><p class="qmeta">{}</p><pre>{}</pre>"#,
            escape(&t!("engine.export.query", id = &q.id)),
            escape(&stats_line(w, q)),
            escape(&export.sql_text(&q.text))
        );
        if let Some(plan) = &q.plan {
            let plan = export.prepare_plan(plan)?;
            let view = export.plan_view(&plan)?;
            // The step the finding names, else its plan's working step where the finding is about one.
            let focus = culprit_core::analysis::finding_step_in(finding, r, view).map(|node| node.id);
            let label = t!("engine.export.page.plan_of_query", id = &q.id);
            let _ = write!(
                out,
                r#"<div class="wrap" style="margin-top:12px">{}</div>"#,
                diagram_in(
                    culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable(),
                    &HashMap::new(),
                    focus,
                    &label,
                    &format!("f{index}q{qi}")
                )
            );
            if let Some(node) = focus.and_then(|id| plan.nodes().into_iter().find(|n| n.id == id)) {
                let step = format!("<b>{}</b>", escape(&node_label_for_grammar(node, view.policy().grammar())));
                let predicate = node
                    .predicate
                    .as_deref()
                    .or(node.seek_predicate.as_deref())
                    .map(|p| format!("<code>{}</code>", escape(&format::predicate(p))));
                // A share only where the plan can state one, and rows only where it estimates them.
                let share = plan.weighed().then(|| culprit_core::analysis::finding_step_share_in(view, node));
                let rows = || escape(&rows_phrase(node));
                let said = match (share, predicate) {
                    (None, None) => t!("engine.export.page.step.plain", step = step),
                    (None, Some(predicate)) => t!("engine.export.page.step.on", step = step, predicate = predicate),
                    (Some(None), None) => t!("engine.export.page.step.rows", step = step, rows = rows()),
                    (Some(None), Some(predicate)) => {
                        t!("engine.export.page.step.rows_on", step = step, rows = rows(), predicate = predicate)
                    }
                    (Some(Some(s)), None) => {
                        t!("engine.export.page.step.share_rows", step = step, share = format::percent(s), rows = rows())
                    }
                    (Some(Some(s)), Some(predicate)) => t!(
                        "engine.export.page.step.share_rows_on",
                        step = step,
                        share = format::percent(s),
                        rows = rows(),
                        predicate = predicate
                    ),
                };
                let why = super::finding_no_share_reason(export, node, q)
                    .map(|w| format!(" {}", escape(&w.replace('`', ""))))
                    .unwrap_or_default();
                let _ = write!(out, r#"<p class="note" style="margin-top:8px">{said}{why}</p>"#);
            }
        }
    }
    if let Some(fix) = &finding.fix {
        let _ = write!(
            out,
            r#"<h2>{}</h2><div class="callout"><p>{}</p>"#,
            escape(&t!("engine.export.fix")),
            escape(&fix.summary)
        );
        if let Some(sql) = &fix.sql {
            let _ = write!(out, "<pre>{}</pre>", escape(export.fix_sql(sql)?.trim()));
        }
        if let Some(c) = &fix.cost {
            let _ = write!(
                out,
                r#"<p class="note" style="margin:10px 0 0">{}</p>"#,
                escape(&t!("engine.export.cost", cost = c))
            );
        }
        out.push_str("</div>");
    }
    if !finding.verify.is_empty() {
        let _ = write!(out, r#"<h2>{}</h2><ol class="verify">"#, escape(&t!("engine.export.how_to_verify")));
        for step in &finding.verify {
            let _ = write!(out, "<li>{}</li>", escape(step));
        }
        // Only where a re-scan can show it gone: not for statements that stopped, nor on running totals.
        if verify_after_rescan {
            let command = format!("<code>culprit verify &lt;connection&gt; {}</code>", escape(public_id));
            let _ = write!(out, "<li>{}</li>", t!("engine.export.page.verify_after", command = command));
        }
        out.push_str("</ol>");
    }
    if !finding.caveats.is_empty() {
        let _ = write!(out, r#"<h2>{}</h2><ul class="more">"#, escape(&t!("engine.export.before_you_act")));
        for c in &finding.caveats {
            let _ = write!(out, "<li>{}</li>", escape(c));
        }
        out.push_str("</ul>");
    }
    if let Some(plan) = queries.first().and_then(|(_, q)| q.plan.as_ref()) {
        let plan = export.prepare_plan(plan)?;
        let view = export.plan_view(&plan)?;
        out.push_str(&notes_html_for(options, &plan, view.policy().grammar()));
    }
    out.push_str("</section>");
    Ok(())
}

pub fn finding_html_in(
    report: &culprit_core::ResolvedReport<'_>,
    finding: &Finding,
    options: &ExportOptions,
) -> culprit_model::error::Result<String> {
    finding_page(ReportExport::new(report.wire(), *report.snapshot(), options)?, finding)
}

pub(super) fn finding_page(export: ReportExport<'_>, finding: &Finding) -> culprit_model::error::Result<String> {
    let mut body = String::new();
    let title = export.finding(finding)?;
    finding_body(&mut body, &export, finding, "h1", 0)?;
    let chip = t!("engine.export.page.finding_chip", id = finding.id.as_str());
    Ok(page(&title.title, &[export.label().to_string(), chip], &body, export.options, &exported_at()))
}

pub fn report_html_in(
    report: &culprit_core::ResolvedReport<'_>,
    options: &ExportOptions,
) -> culprit_model::error::Result<String> {
    report_page(report.wire(), *report.snapshot(), options)
}

fn report_page(
    report: &Report,
    snapshot: culprit_core::ResolvedSnapshot<'_>,
    options: &ExportOptions,
) -> culprit_model::error::Result<String> {
    let export = ReportExport::new(report, snapshot, options)?;
    let n = report.findings.len();
    let mut body = format!(
        r#"<h1>{}</h1><p class="sub">{}</p>"#,
        escape(&t!("engine.export.page.opportunities", n = n, count = n.to_string())),
        escape(&t!("engine.export.page.report_sub", server = server_line(&export), when = &report.snapshot.taken_at))
    );
    if n == 0 {
        let _ = write!(body, "<p>{}</p>", escape(&t!("engine.export.nothing_stands_out")));
    } else {
        body.push_str(r#"<ul class="scen" style="margin-top:18px">"#);
        for f in &report.findings {
            let finding = export.finding(f)?;
            let _ = write!(
                body,
                r#"<li><span class="tag">{}</span><div><div class="t"><span class="sev {}"></span>{}</div></div></li>"#,
                escape(&finding.impact.label),
                severity(f),
                escape(&finding.title)
            );
        }
        body.push_str("</ul>");
        if let Some(more) = unlisted_findings(&report.assessments) {
            let _ = write!(body, "<p>{}</p>", escape(&more));
        }
        for (i, f) in report.findings.iter().take(10).enumerate() {
            finding_body(&mut body, &export, f, "h1", i + 1)?;
        }
    }
    let label = snapshot.server().name();
    Ok(page(&t!("engine.export.page.report_title"), &[label.to_string()], &body, options, &exported_at()))
}
