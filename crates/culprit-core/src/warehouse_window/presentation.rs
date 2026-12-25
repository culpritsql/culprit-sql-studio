//! One reader projection words typed qualifications; no displayed text determines availability or authority.
use super::WarehouseWindowReport;
use culprit_checks::views::early_warnings::{self, Found};
use culprit_protocol::{WarehouseWindowGap, WarehouseWindowView, WindowPublishedRules};

pub fn prepare_window_report_for_reader(report: &mut WarehouseWindowReport) {
    report.qualifications.clear();
    if report.request.view == WarehouseWindowView::EarlyWarnings {
        keep_warnings(report);
        let nobody_looked = report.gaps.iter().any(|gap| matches!(gap, WarehouseWindowGap::NoPublishedAnalyses));
        if report.published.is_empty() && report.request.after.is_none() && !nobody_looked {
            report.qualifications.push(culprit_model::t!("window.reader.no_warnings"));
        }
    }
    for text in report.gaps.iter().map(WarehouseWindowGap::explanation) {
        if !report.qualifications.contains(&text) {
            report.qualifications.push(text);
        }
    }
    if !report.discovery_complete {
        report.qualifications.push(culprit_model::t!("window.reader.partial"));
    }
    if let Some(workload) = report.workload.analysis() {
        let mut gap_kinds = std::collections::HashSet::new();
        let mut comparison_kinds = std::collections::HashSet::new();
        let mut context_issues = vec![];
        for gap in &workload.gaps {
            if gap_kinds.insert(std::mem::discriminant(gap)) {
                report.qualifications.push(gap.explanation());
            }
        }
        for section in &workload.sections {
            for issue in &section.context_issues {
                if !context_issues.contains(issue) {
                    context_issues.push(*issue);
                    report.qualifications.push(issue.explanation());
                }
            }
            for gap in &section.comparison.gaps {
                if comparison_kinds.insert(std::mem::discriminant(gap)) {
                    report.qualifications.push(gap.explanation());
                }
            }
        }
    }
    for published in &mut report.published {
        published.limitations = published.context.description.limitations();
        if !published.read_complete {
            let analysis = &published.context.capture;
            let waits = |gap: &WarehouseWindowGap| matches!(gap, WarehouseWindowGap::NotVisibleYet { capture } if capture == analysis);
            published.limitations.push(match report.gaps.iter().any(waits) {
                true => culprit_model::t!("window.reader.not_visible_yet"),
                false => culprit_model::t!("window.reader.incomplete"),
            });
        }
        if matches!(published.rules, WindowPublishedRules::OtherRules { .. }) {
            published.limitations.push(culprit_model::t!("window.reader.other_rules"));
        }
        for row in &mut published.changes {
            row.change.change.refresh_language();
        }
        for placement in published
            .findings
            .iter_mut()
            .map(|row| &mut row.placement)
            .chain(published.changes.iter_mut().map(|row| &mut row.placement))
        {
            placement.qualification = placement.explanation();
        }
    }
    report.incident_limitations = culprit_protocol::incident_analysis_limitations(&report.incidents);
}

/// The same analyses also found other things. They are in the published answers.
fn keep_warnings(report: &mut WarehouseWindowReport) {
    let found: Vec<_> = report
        .published
        .iter()
        .flat_map(|analysis| {
            let until = &analysis.context.description.observed_until;
            analysis.findings.iter().map(move |row| Found {
                cause: &row.finding.identity.id,
                until,
                is_warning: row.finding.finding.facts.outlook.is_some() && !row.finding.finding.inactive,
            })
        })
        .collect();
    // The times were checked with the record.
    let mut listed = early_warnings::listed(&found).unwrap_or_default().into_iter();
    for analysis in &mut report.published {
        analysis.findings.retain(|_| listed.next().unwrap_or(true));
        analysis.changes.clear();
    }
}
