//! Finding, report and verification wording projects the original decisions.
use super::{ReportExport, exported_at, finding_line, node_label_for_grammar, rows_phrase, server_line, stats_line};
use culprit_core::Finding;
use culprit_model::check_evidence::unlisted_findings;
use culprit_model::plan::export::ExportOptions;
use culprit_model::reports::digest::{DigestDetail, DigestMetric, DigestQuery};
use culprit_model::reports::verification::{Verification, VerifyStatus};
use culprit_model::{Metric, format, t};
use culprit_plans::export::markdown::{cell, code, fence, footer, notes_section_for, redaction_note, text};
use std::fmt::Write;

/// A finding's metric as the brief says it (`culprit_core::analysis::metric_text_in`): a total wait to the second, as its title.
pub(crate) fn metric_text(m: &Metric, policies: &culprit_check_kit::engine_policy::AnalysisPolicies) -> String {
    culprit_core::analysis::metric_text_in(m, policies)
}

/// One finding in full for a digest (a chat thread, a ticket): the same pieces as [`finding_markdown`], always
/// redacted, as data for the consumer to lay out.
pub fn finding_detail_in(
    report: &culprit_core::ResolvedReport<'_>,
    finding: &Finding,
) -> culprit_model::error::Result<DigestDetail> {
    let options = ExportOptions::default();
    let export = ReportExport::new(report.wire(), *report.snapshot(), &options)?;
    detail(export.finding(finding)?.into_owned(), report.snapshot())
}

/// Only the digest projection supplies display text. Query plans remain bound to
/// the original snapshot, exactly as they are for a standalone finding.
pub(crate) fn finding_detail_shared_in(
    view: &culprit_core::analysis::DigestView<'_>,
    id: &str,
    snapshot: &culprit_core::ResolvedSnapshot<'_>,
) -> culprit_model::error::Result<DigestDetail> {
    let finding = view.findings().iter().find(|f| f.id == id).ok_or(culprit_model::EngineRefusal::InvalidSource)?;
    detail(finding.clone(), snapshot)
}

fn detail(f: Finding, snapshot: &culprit_core::ResolvedSnapshot<'_>) -> culprit_model::error::Result<DigestDetail> {
    let s = snapshot.wire();
    let grammar = snapshot.engine().grammar();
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
                    Ok(DigestQuery {
                        stats: stats_line(w, q),
                        sql: culprit_model::sql::redact_sql_for_grammar(q.text.trim(), grammar),
                        plan,
                        note: r.note.clone(),
                    })
                })
                .collect::<culprit_model::error::Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let f = f.base;
    Ok(DigestDetail {
        confidence: format!("{:?}", f.confidence).to_lowercase(),
        summary: f.summary,
        metrics: f
            .metrics
            .iter()
            .take(6)
            .map(|m| DigestMetric { label: m.label.clone(), value: metric_text(m, snapshot.policies()) })
            .collect(),
        queries,
        fix: f.fix,
        verify: f.verify,
        caveats: f.caveats,
    })
}

fn detail_plan(
    snapshot: &culprit_core::ResolvedSnapshot<'_>,
    finding: &Finding,
    reference: &culprit_model::finding::QueryRef,
    plan: &culprit_portable_roster::BuiltinPlan,
) -> culprit_model::error::Result<Option<String>> {
    use culprit_portable_roster::PlanView;

    let view = PlanView::resolve(plan, snapshot.roster())?;
    let plan = culprit_plans::redact_plan_in(view.wire(), crate::plan_io::scope(snapshot.roster()))?;
    let view = PlanView::resolve(&plan, snapshot.roster())?;
    let Some(node) = culprit_core::analysis::finding_step_in(finding, reference, view) else { return Ok(None) };
    let share = culprit_core::analysis::finding_step_share_in(view, node);
    let grammar = view.policy().grammar();
    let mut line = match (plan.weighed(), share) {
        (true, Some(share)) => {
            format!(
                "{}: {} of the plan's cost, {}",
                node_label_for_grammar(node, grammar),
                format::percent(share),
                rows_phrase(node)
            )
        }
        (true, None) => format!("{}: {}", node_label_for_grammar(node, grammar), rows_phrase(node)),
        (false, _) => node_label_for_grammar(node, grammar),
    };
    if let Some(predicate) = node.predicate.as_deref().or(node.seek_predicate.as_deref()) {
        let _ = write!(line, ", on `{}`", format::predicate(predicate));
    }
    Ok(Some(line))
}

pub fn finding_markdown_in(
    report: &culprit_core::ResolvedReport<'_>,
    finding: &Finding,
    options: &ExportOptions,
) -> culprit_model::error::Result<String> {
    finding_document(ReportExport::new(report.wire(), *report.snapshot(), options)?, finding)
}

pub(super) fn finding_document(export: ReportExport<'_>, finding: &Finding) -> culprit_model::error::Result<String> {
    let mut out = String::new();
    finding_section(&mut out, &export, finding, "##")?;
    footer(&mut out, Some(finding.id.as_str()), &exported_at());
    Ok(out)
}

fn finding_section(
    out: &mut String,
    export: &ReportExport<'_>,
    finding: &Finding,
    level: &str,
) -> culprit_model::error::Result<()> {
    let report = export.report;
    let s = &report.snapshot;
    let options = export.options;
    let public_id = &finding.id;
    let verify_after_rescan = culprit_core::analysis::gone_after_rescan(report, finding);
    let finding = &*export.finding(finding)?;
    let _ = writeln!(out, "{level} {}\n", text(&finding.title));
    let impact = if finding.impact.label.is_empty() { String::new() } else { format!("**{}**", finding.impact.label) };
    let _ = writeln!(out, "{}\n", finding_line(export, finding, impact));
    let _ = writeln!(out, "{}\n", text(&finding.summary));
    if !finding.metrics.is_empty() {
        for m in &finding.metrics {
            let _ = writeln!(out, "- {}: **{}**", text(&m.label), text(&metric_text(m, export.snapshot.policies())));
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
            if let Some(node) = culprit_core::analysis::finding_step_in(finding, r, view) {
                let step = format!("**{}**", text(&node_label_for_grammar(node, view.policy().grammar())));
                let predicate =
                    node.predicate.as_deref().or(node.seek_predicate.as_deref()).map(|p| code(&format::predicate(p)));
                let share = plan.weighed().then(|| culprit_core::analysis::finding_step_share_in(view, node));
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
                if let Some(why) = super::finding_no_share_reason(export, node, q) {
                    let _ = write!(line, " {}", text(&why.replace('`', "")));
                }
                let _ = writeln!(out, "{line}\n");
            }
        }
    }
    if let Some(fix) = &finding.fix {
        let _ = writeln!(out, "**{}** {}\n", t!("engine.export.md.fix"), text(&fix.summary));
        if let Some(sql) = &fix.sql {
            fence(out, "sql", &export.fix_sql(sql)?);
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
        if verify_after_rescan {
            let command = format!("`culprit verify <connection> {public_id}`");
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
        let plan = export.prepare_plan(plan)?;
        let view = export.plan_view(&plan)?;
        notes_section_for(out, options, &plan, view.policy().grammar());
    }
    Ok(())
}

pub fn report_markdown_in(
    report: &culprit_core::ResolvedReport<'_>,
    options: &ExportOptions,
) -> culprit_model::error::Result<String> {
    report_document(ReportExport::new(report.wire(), *report.snapshot(), options)?)
}

fn report_document(export: ReportExport<'_>) -> culprit_model::error::Result<String> {
    let report = export.report;
    let options = export.options;
    let mut out = String::new();
    let s = &report.snapshot;
    let n = report.findings.len();
    let _ = writeln!(out, "## {}\n", t!("engine.export.md.report_title", n = n, count = n.to_string()));
    let _ =
        writeln!(out, "{}\n", t!("engine.export.md.report_scanned", server = server_line(&export), when = &s.taken_at));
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
        if let Some(more) = unlisted_findings(&report.assessments) {
            let _ = writeln!(out, "_{more}_\n");
        }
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
        culprit_model::Severity::High => "🔴",
        culprit_model::Severity::Medium => "🟠",
        culprit_model::Severity::Low => "🔵",
    }
}

/// The verification as Markdown, for a PR comment after the fix shipped.
pub fn verification_markdown(v: &Verification, options: &ExportOptions) -> String {
    let redacted;
    let v = if options.redacts() {
        let mut copy = v.clone();
        crate::presentation::disclosure::redact_verification(&mut copy, None);
        redacted = copy;
        &redacted
    } else {
        v
    };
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
    let (before, after) = culprit_model::changes::range_times(&v.before_taken_at, &v.after_taken_at);
    let _ = writeln!(out, "\n<sub>{}</sub>", t!("engine.export.md.scans", before = before, after = after));
    out
}
