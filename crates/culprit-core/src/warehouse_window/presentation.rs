//! One reader projection words typed qualifications; no displayed text determines availability or authority.
use super::WarehouseWindowReport;
use culprit_protocol::{WarehouseWindowGap, WindowPublishedRules};
pub fn prepare_window_report_for_reader(report: &mut WarehouseWindowReport) {
    report.qualifications.clear();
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
    // Keep the existing incident/caller/role renderer as the one owner, without cloning the report.
    report.incident_limitations = culprit_protocol::prepare_incident_report(&mut report.incidents);
}
