//! Finding/report/verification wording retains its Checks and report-reanalysis owners.
use super::{ExportOptions, ReportExport, exported_at, finding_line, node_label, rows_phrase, server_line, stats_line};
use culprit_core::{Finding, Metric, Report, Verification, VerifyStatus, format, t};
use culprit_plans::export::markdown::{cell, code, fence, footer, notes_section, redaction_note, text};
use std::fmt::Write;

/// A finding's metric as the brief says it (`culprit_checks::metric_text`): a total wait to the second, as its title.
pub(crate) fn metric_text(m: &Metric) -> String {
    culprit_checks::metric_text(m)
}

/// One finding in full for a digest (a chat thread, a ticket): the same pieces as [`finding_markdown`], always
/// redacted, as data for the consumer to lay out.
pub fn finding_detail(report: &Report, finding: &Finding) -> culprit_core::DigestDetail {
    let shared = super::shared_report(report);
    detail_saved(report, super::shareable(report, &shared, finding))
}

#[cfg(test)]
pub(crate) fn finding_detail_shared(report: &Report, finding: &Finding) -> culprit_core::DigestDetail {
    detail_saved(report, super::shareable(report, report, finding))
}

fn detail_saved(report: &Report, finding: Finding) -> culprit_core::DigestDetail {
    detail(report, finding, None).expect("legacy export has no admission")
}

/// The digest already holds the rechecked finding from redacted input.
pub(crate) fn finding_detail_shared_in(
    report: &Report,
    finding: &Finding,
    snapshot: &culprit_core::ResolvedSnapshot<'_>,
) -> culprit_core::Result<culprit_core::DigestDetail> {
    let redacted = culprit_core::redact::redact_finding_in(finding, snapshot)?;
    detail(report, super::keep_rechecked_fix(redacted, Some(finding)), Some(snapshot))
}

fn detail(
    report: &Report,
    f: Finding,
    snapshot: Option<&culprit_core::ResolvedSnapshot<'_>>,
) -> culprit_core::Result<culprit_core::DigestDetail> {
    let s = &report.snapshot;
    let grammar = snapshot.map_or_else(|| s.server.engine.grammar(), |snapshot| snapshot.engine().grammar());
    let queries = s
        .workload
        .as_ref()
        .map(|w| {
            f.queries
                .iter()
                .filter_map(|r| w.query(&r.id).map(|q| (r, q)))
                .take(2)
                .map(|(r, q)| {
                    let plan = q.plan.as_ref().map(|plan| detail_plan(snapshot, &f, r, plan)).transpose()?.flatten();
                    Ok(culprit_core::DigestQuery {
                        stats: stats_line(w, q),
                        sql: culprit_core::redact::redact_sql_for_grammar(q.text.trim(), grammar),
                        plan,
                        note: r.note.clone(),
                    })
                })
                .collect::<culprit_core::Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(culprit_core::DigestDetail {
        confidence: format!("{:?}", f.confidence).to_lowercase(),
        summary: f.summary,
        metrics: f
            .metrics
            .iter()
            .take(6)
            .map(|m| culprit_core::DigestMetric { label: m.label.clone(), value: metric_text(m) })
            .collect(),
        queries,
        fix: f.fix,
        verify: f.verify,
        caveats: f.caveats,
    })
}

fn detail_plan(
    snapshot: Option<&culprit_core::ResolvedSnapshot<'_>>,
    finding: &Finding,
    reference: &culprit_core::QueryRef,
    plan: &culprit_core::Plan,
) -> culprit_core::Result<Option<String>> {
    use culprit_core::engines::PlanView;

    let view = snapshot.map(|snapshot| PlanView::resolve(plan, snapshot.roster())).transpose()?;
    let plan = view.map_or_else(|| culprit_plans::redact_plan(plan), culprit_plans::redact_plan_in);
    let view = view.map(|view| PlanView::open(&plan, view.policy())).transpose()?;
    let node = view.map_or_else(
        || culprit_checks::finding_step(finding, reference, &plan),
        |view| culprit_checks::finding_step_in(finding, reference, view),
    );
    let Some(node) = node else { return Ok(None) };
    let share = view.map_or_else(
        || culprit_checks::finding_step_share(&plan, node),
        |view| culprit_checks::finding_step_share_in(view, node),
    );
    let mut line = match (plan.weighed(), share) {
        (true, Some(share)) => {
            format!("{}: {} of the plan's cost, {}", node_label(node), format::percent(share), rows_phrase(node))
        }
        (true, None) => format!("{}: {}", node_label(node), rows_phrase(node)),
        (false, _) => node_label(node),
    };
    if let Some(predicate) = node.predicate.as_deref().or(node.seek_predicate.as_deref()) {
        let _ = write!(line, ", on `{}`", format::predicate(predicate));
    }
    Ok(Some(line))
}

/// One finding as a PR section: what's happening, the evidence, the query and its plan, the fix and how to verify it.
pub fn finding_markdown(report: &Report, finding: &Finding, options: &ExportOptions) -> String {
    finding_document(ReportExport::new(report, None, options).expect("legacy export has no admission"), finding)
        .expect("legacy export has no admission")
}

pub fn finding_markdown_in(
    report: &culprit_core::ResolvedReport<'_>,
    finding: &Finding,
    options: &ExportOptions,
) -> culprit_core::Result<String> {
    finding_document(ReportExport::new(report.wire(), Some(*report.snapshot()), options)?, finding)
}

pub(super) fn finding_document(export: ReportExport<'_>, finding: &Finding) -> culprit_core::Result<String> {
    let mut out = String::new();
    finding_section(&mut out, &export, finding, "##")?;
    footer(&mut out, Some(&finding.id), &exported_at());
    Ok(out)
}

/// `shared` is the report checked from its redacted snapshot when the export redacts (see `shared_report`).
fn finding_section(
    out: &mut String,
    export: &ReportExport<'_>,
    finding: &Finding,
    level: &str,
) -> culprit_core::Result<()> {
    let report = export.report;
    let s = &report.snapshot;
    let options = export.options;
    let finding = &*export.finding(finding)?;
    let _ = writeln!(out, "{level} {}\n", text(&finding.title));
    let impact = if finding.impact.label.is_empty() { String::new() } else { format!("**{}**", finding.impact.label) };
    let _ = writeln!(out, "{}\n", finding_line(report, finding, impact));
    let _ = writeln!(out, "{}\n", text(&finding.summary));
    if !finding.metrics.is_empty() {
        for m in &finding.metrics {
            let _ = writeln!(out, "- {}: **{}**", text(&m.label), text(&metric_text(m)));
        }
        let _ = writeln!(out);
    }
    let queries: Vec<_> =
        finding.queries.iter().filter_map(|r| s.workload.as_ref()?.query(&r.id).map(|q| (r, q))).take(3).collect();
    for (r, q) in &queries {
        let w = s.workload.as_ref().expect("filtered on workload");
        let _ = writeln!(out, "**{}** · {}\n", t!("engine.export.query", id = code(&q.id)), stats_line(w, q));
        fence(out, "sql", &export.sql_text(&q.text));
        if let Some(plan) = &q.plan {
            let plan = export.prepare_plan(plan)?;
            let view = export.plan_view(&plan)?;
            // The step the finding names, else its plan's working step where the finding is about one.
            if let Some(node) = view.map_or_else(
                || culprit_checks::finding_step(finding, r, &plan),
                |view| culprit_checks::finding_step_in(finding, r, view),
            ) {
                let step = format!("**{}**", node_label(node));
                let predicate =
                    node.predicate.as_deref().or(node.seek_predicate.as_deref()).map(|p| code(&format::predicate(p)));
                let share = plan.weighed().then(|| {
                    view.map_or_else(
                        || culprit_checks::finding_step_share(&plan, node),
                        |view| culprit_checks::finding_step_share_in(view, node),
                    )
                });
                let mut line = match (share, predicate) {
                    (None, None) => t!("engine.export.md.step.plain", step = step),
                    (None, Some(predicate)) => t!("engine.export.md.step.on", step = step, predicate = predicate),
                    (Some(None), None) => t!("engine.export.md.step.rows", step = step, rows = rows_phrase(node)),
                    (Some(None), Some(predicate)) => t!(
                        "engine.export.md.step.rows_on",
                        step = step,
                        rows = rows_phrase(node),
                        predicate = predicate
                    ),
                    (Some(Some(s)), None) => t!(
                        "engine.export.md.step.share_rows",
                        step = step,
                        share = format::percent(s),
                        rows = rows_phrase(node)
                    ),
                    (Some(Some(s)), Some(predicate)) => t!(
                        "engine.export.md.step.share_rows_on",
                        step = step,
                        share = format::percent(s),
                        rows = rows_phrase(node),
                        predicate = predicate
                    ),
                };
                // Where the plan can't state the step's share, why.
                if let Some(why) = super::finding_no_share_reason(export, &plan, node, q) {
                    let _ = write!(line, " {}", text(&why.replace('`', "")));
                }
                let _ = writeln!(out, "{line}\n");
            }
        }
    }
    if let Some(fix) = &finding.fix {
        let _ = writeln!(out, "**{}** {}\n", t!("engine.export.md.fix"), text(&fix.summary));
        if let Some(sql) = &fix.sql {
            fence(out, "sql", sql);
        }
        if let Some(cost) = &fix.cost {
            let _ = writeln!(out, "_{}_ {}\n", t!("engine.export.md.cost"), text(cost));
        }
    }
    if !finding.verify.is_empty() {
        let _ = writeln!(out, "**{}**\n", t!("engine.export.how_to_verify"));
        for (i, step) in finding.verify.iter().enumerate() {
            let _ = writeln!(out, "{}. {step}", i + 1);
        }
        // Only where a re-scan can show it gone: not for statements that stopped, nor on running totals.
        if culprit_checks::gone_after_rescan(export.shared.as_ref().unwrap_or(report), finding) {
            let command = format!("`culprit verify <connection> {}`", finding.id);
            let _ = writeln!(
                out,
                "{}. {}",
                finding.verify.len() + 1,
                t!("engine.export.md.verify_after", command = command)
            );
        }
        out.push('\n');
    }
    if !finding.caveats.is_empty() {
        let _ = writeln!(out, "**{}**\n", t!("engine.export.before_you_act"));
        for c in &finding.caveats {
            let _ = writeln!(out, "- {c}");
        }
        let _ = writeln!(out);
    }
    if let Some(plan) = queries.first().and_then(|(_, q)| q.plan.as_ref()) {
        notes_section(out, &options.notes, plan);
    }
    Ok(())
}

/// Every finding of a scan: a summary table and the top findings in full.
pub fn report_markdown(report: &Report, options: &ExportOptions) -> String {
    report_document(ReportExport::new(report, None, options).expect("legacy export has no admission"))
        .expect("legacy export has no admission")
}

pub fn report_markdown_in(
    report: &culprit_core::ResolvedReport<'_>,
    options: &ExportOptions,
) -> culprit_core::Result<String> {
    report_document(ReportExport::new(report.wire(), Some(*report.snapshot()), options)?)
}

fn report_document(export: ReportExport<'_>) -> culprit_core::Result<String> {
    let report = export.report;
    let options = export.options;
    let mut out = String::new();
    let s = &report.snapshot;
    let n = report.findings.len();
    let _ = writeln!(out, "## {}\n", t!("engine.export.md.report_title", n = n, count = n.to_string()));
    let _ =
        writeln!(out, "{}\n", t!("engine.export.md.report_scanned", server = server_line(report), when = &s.taken_at));
    redaction_note(&mut out, options);
    if report.findings.is_empty() {
        let _ = writeln!(out, "{}\n", t!("engine.export.nothing_stands_out"));
    } else {
        let (finding, impact) = (t!("engine.export.column.finding"), t!("engine.export.column.impact"));
        let _ = writeln!(out, "| | {finding} | {impact} |\n|---|---|---|");
        for f in &report.findings {
            let finding = export.finding(f)?;
            let _ =
                writeln!(out, "| {} | {} | {} |", severity_dot(f), cell(&finding.title), cell(&finding.impact.label));
        }
        let _ = writeln!(out);
        for f in report.findings.iter().take(5) {
            finding_section(&mut out, &export, f, "###")?;
        }
        if report.findings.len() > 5 {
            let other = report.findings.len() - 5;
            let line = t!(
                "engine.export.md.other_findings",
                n = other,
                count = other.to_string(),
                command = "`culprit show <connection> <id>`"
            );
            let _ = writeln!(out, "_{line}_\n");
        }
    }
    footer(&mut out, None, &exported_at());
    Ok(out)
}

fn severity_dot(f: &Finding) -> &'static str {
    if !f.is_actionable() {
        return "○";
    }
    match f.severity {
        culprit_core::Severity::High => "🔴",
        culprit_core::Severity::Medium => "🟠",
        culprit_core::Severity::Low => "🔵",
    }
}

/// The verification as Markdown, for a PR comment after the fix shipped.
pub fn verification_markdown(v: &Verification) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "**{}**\n", text(&v.summary));
    for f in v.findings.iter().chain(v.new_findings.iter()) {
        let mark = match f.status {
            VerifyStatus::Fixed => format!("✅ {}", t!("engine.export.verify.fixed")),
            VerifyStatus::StillPresent => format!("⏳ {}", t!("engine.export.verify.still_present")),
            VerifyStatus::Unknown => format!("❔ {}", t!("engine.export.verify.unknown")),
            VerifyStatus::New => format!("🆕 {}", t!("engine.export.verify.new")),
        };
        let impact = match (&f.before, &f.after) {
            (Some(b), Some(a)) if b != a => format!(" ({b} → {a})"),
            (Some(b), None) => format!(" ({})", t!("engine.export.verify.was", before = b)),
            (_, Some(a)) => format!(" ({a})"),
            _ => String::new(),
        };
        let _ = writeln!(out, "- {mark}: {}{}", text(&f.title), text(&impact));
        if let Some(note) = &f.note {
            let _ = writeln!(out, "  {}", text(note));
        }
    }
    let (before, after) = culprit_core::changes::range_times(&v.before_taken_at, &v.after_taken_at);
    let _ = writeln!(out, "\n<sub>{}</sub>", t!("engine.export.md.scans", before = before, after = after));
    out
}
