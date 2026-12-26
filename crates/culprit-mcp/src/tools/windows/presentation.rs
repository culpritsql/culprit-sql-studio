//! Compact original fields only. The evidence service owns clocks, relationships and analysis.

use super::super::{
    cases::{Case, Cut, preview, truncated},
    incidents::presentation::Presentation as Incidents,
};
use super::*;
use culprit_core::{
    CollectedWindowSection, DerivedChange, DerivedFinding, WarehouseWindowReport, WindowPublishedAnalysis,
    WindowWorkload,
};
use culprit_evidence::analytical::ranked_answers::MOST_ANSWERS;
use culprit_model::error::Result;
use culprit_protocol::WindowRowPlacement;
use culprit_protocol::derived_diagnosis::RankedAnswer;
use culprit_protocol::{PublishedResourceCursor, WarehouseWindowQuery};
use serde::Serialize;
const ROWS: usize = 8;
const REASONS: usize = 16;

pub(super) fn value(report: &WarehouseWindowReport, roster: &culprit_model::Roster) -> Result<Value> {
    let mut output = Presentation::new(report, roster)?;
    while !super::super::response::admits(&output)? {
        if !output.trim() {
            return Err(super::super::response::presentation_too_large());
        }
    }
    super::super::response::value(output)
}
#[derive(Serialize)]
struct Presentation<'a> {
    request: &'a WarehouseWindowQuery,
    discovery_complete: bool,
    next: &'a Option<PublishedResourceCursor>,
    qualifications: Vec<String>,
    qualifications_omitted: usize,
    /// How many cases the window has. The list can hold fewer.
    cases: u32,
    answers: Cut<&'a RankedAnswer>,
    incidents: Incidents<'a>,
    published_available: usize,
    published_omitted: usize,
    published: Vec<Analysis<'a>>,
    workload: Workload,
    presentation_complete: bool,
    archive_work: &'a culprit_protocol::CollectedEvidenceMetrics,
}
impl<'a> Presentation<'a> {
    fn new(report: &'a WarehouseWindowReport, roster: &culprit_model::Roster) -> Result<Self> {
        let mut output = Self {
            request: &report.request,
            discovery_complete: report.discovery_complete,
            next: &report.next,
            qualifications: report.qualifications.iter().take(REASONS).map(|text| preview(text)).collect(),
            qualifications_omitted: report.qualifications.len().saturating_sub(REASONS),
            cases: report.answers.cases,
            answers: Cut::new(&report.answers.worst, MOST_ANSWERS, |answer| answer),
            incidents: Incidents::new(&report.incidents),
            published_available: report.published.len(),
            published_omitted: 0,
            published: report
                .published
                .iter()
                .take(ROWS)
                .map(|analysis| Analysis::new(analysis, roster))
                .collect::<Result<_>>()?,
            workload: match &report.workload {
                WindowWorkload::NotRequested => Workload::NotRequested,
                WindowWorkload::Evaluated { analysis } => Workload::Evaluated {
                    analysis: Sections {
                        sections_available: analysis.sections.len(),
                        sections_omitted: analysis.sections.len().saturating_sub(ROWS),
                        sections: analysis.sections.iter().take(ROWS).map(section).collect(),
                    },
                },
            },
            presentation_complete: !report.qualifications.iter().take(REASONS).any(|text| truncated(text)),
            archive_work: &report.archive_work,
        };
        output.recount();
        Ok(output)
    }
    fn recount(&mut self) {
        self.published_omitted = self.published_available - self.published.len();
        self.presentation_complete &= self.qualifications_omitted == 0
            && self.published_omitted == 0
            && self.published.iter().all(Analysis::complete)
            && self.incidents.is_complete()
            && self.answers.complete(|_| true)
            && self.answers.len() == self.cases as usize
            && self.workload.complete();
    }
    fn trim_qualification(&mut self) -> bool {
        if self.qualifications.pop().is_none() {
            return false;
        }
        self.qualifications_omitted += 1;
        true
    }

    fn trim(&mut self) -> bool {
        let changed = self.published.iter_mut().rev().any(Analysis::trim)
            || self.workload.trim()
            || self.incidents.trim()
            || self.published.pop().is_some()
            // What is wrong here is the last thing that a reader can do without.
            || self.answers.trim()
            || self.trim_qualification();
        if changed {
            self.presentation_complete = false;
        }
        self.recount();
        changed
    }
}
/// What the requested workload says, under the names of [`WindowWorkload`].
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Workload {
    NotRequested,
    Evaluated { analysis: Sections },
}
#[derive(Serialize)]
struct Sections {
    sections_available: usize,
    sections_omitted: usize,
    sections: Vec<Value>,
}
impl Workload {
    fn complete(&self) -> bool {
        match self {
            Self::NotRequested => true,
            Self::Evaluated { analysis } => {
                analysis.sections_omitted == 0
                    && analysis.sections.iter().all(|section| section["presentation_complete"] == true)
            }
        }
    }
    fn trim(&mut self) -> bool {
        let Self::Evaluated { analysis } = self else { return false };
        let changed = analysis.sections.pop().is_some();
        analysis.sections_omitted = analysis.sections_available - analysis.sections.len();
        changed
    }
}
#[derive(Serialize)]
struct Context<'a> {
    capture: &'a culprit_protocol::DiagnosticCaptureRef,
    description: Description<'a>,
}
#[derive(Serialize)]
struct Description<'a> {
    observed_from: &'a str,
    observed_until: &'a str,
}
#[derive(Serialize)]
struct Analysis<'a> {
    context: Context<'a>,
    rules: &'a culprit_protocol::WindowPublishedRules,
    read_complete: bool,
    limitations: Vec<String>,
    limitations_omitted: usize,
    findings_available: usize,
    findings_omitted: usize,
    findings: Vec<Value>,
    changes_available: usize,
    changes_omitted: usize,
    changes: Vec<Value>,
    text_truncated: bool,
}
impl<'a> Analysis<'a> {
    fn new(analysis: &'a WindowPublishedAnalysis, roster: &culprit_model::Roster) -> Result<Self> {
        let mut findings = Vec::new();
        let mut findings_complete = true;
        for row in analysis.findings.iter().take(ROWS) {
            let policy = culprit_model::disclosure::SqlDisclosure::redacted(roster.require(row.engine())?);
            let statement = row
                .finding
                .finding
                .fix
                .as_ref()
                .and_then(|fix| fix.sql.as_ref())
                .map(|sql| policy.present_suggested(sql))
                .transpose()?;
            let complete = finding_complete(&row.finding, statement.as_deref());
            findings_complete &= complete;
            findings.push(finding(&row.finding, &row.placement, statement.as_deref(), complete));
        }
        let mut output = Self {
            context: Context {
                capture: &analysis.context.capture,
                description: Description {
                    observed_from: &analysis.context.description.observed_from,
                    observed_until: &analysis.context.description.observed_until,
                },
            },
            rules: &analysis.rules,
            read_complete: analysis.read_complete,
            limitations: analysis.limitations.iter().take(REASONS).map(|text| preview(text)).collect(),
            limitations_omitted: analysis.limitations.len().saturating_sub(REASONS),
            findings_available: analysis.findings.len(),
            findings_omitted: 0,
            findings,
            changes_available: analysis.changes.len(),
            changes_omitted: 0,
            changes: analysis.changes.iter().take(ROWS).map(|row| change(&row.change, &row.placement)).collect(),
            text_truncated: analysis.limitations.iter().take(REASONS).any(|text| truncated(text))
                || !findings_complete
                || !analysis.changes.iter().take(ROWS).all(|row| change_complete(&row.change)),
        };
        output.recount();
        Ok(output)
    }
    fn recount(&mut self) {
        self.findings_omitted = self.findings_available - self.findings.len();
        self.changes_omitted = self.changes_available - self.changes.len();
    }
    fn complete(&self) -> bool {
        self.findings_omitted == 0 && self.changes_omitted == 0 && self.limitations_omitted == 0 && !self.text_truncated
    }
    fn trim(&mut self) -> bool {
        let changed = self.changes.pop().is_some() || self.findings.pop().is_some();
        self.recount();
        changed
    }
}
pub(super) fn finding(
    row: &DerivedFinding,
    placement: &WindowRowPlacement,
    statement: Option<&str>,
    complete: bool,
) -> Value {
    let finding = &row.finding;
    let mut answer = json!({"id":finding.id,"check":finding.check,"severity":finding.severity,"confidence":finding.confidence,
        "title":preview(&finding.title),"summary":preview(&finding.summary),
        "fix":finding.fix.as_ref().map(|fix| json!({"summary":preview(&fix.summary),"sql":statement.map(preview)})),
        "verify":finding.verify.iter().take(REASONS).map(|text| preview(text)).collect::<Vec<_>>(),
        "verify_omitted":finding.verify.len().saturating_sub(REASONS),
        "case":Case::new(&row.case),"guidance":row.guidance,
        "placement":placement,"inputs":row.inputs.iter().take(REASONS).collect::<Vec<_>>(),
        "inputs_omitted":row.inputs.len().saturating_sub(REASONS),
        "presentation_complete":complete});
    answer["identity"] = json!(row.identity);
    if let Some(outlook) = &finding.facts.outlook {
        answer["outlook"] = json!(outlook);
    }
    if !finding.facts.incidents.is_empty() {
        answer["incidents"] = json!(finding.facts.incidents);
    }
    if let Some(more) = row.unlinked_inputs {
        answer["unlinked_inputs"] = json!(more);
    }
    answer
}
fn change(row: &DerivedChange, placement: &WindowRowPlacement) -> Value {
    let change = &row.change;
    json!({"id":change.id,"kind":change.kind,"source":change.source,"at":change.at,"after":change.after,"until":change.until,
        "title":preview(change.title.text()),"detail":change.detail.as_ref().map(|text| preview(text.text())),
        "placement":placement,"inputs":row.inputs.iter().take(REASONS).collect::<Vec<_>>(),
        "inputs_omitted":row.inputs.len().saturating_sub(REASONS),
        "presentation_complete":change_complete(row)})
}
fn finding_complete(row: &DerivedFinding, statement: Option<&str>) -> bool {
    let finding = &row.finding;
    row.inputs.len() <= REASONS
        && finding.verify.len() <= REASONS
        && !truncated(&finding.title)
        && !truncated(&finding.summary)
        && !finding.verify.iter().take(REASONS).any(|text| truncated(text))
        && !finding.fix.as_ref().is_some_and(|fix| truncated(&fix.summary) || statement.is_some_and(truncated))
        && Case::new(&row.case).complete()
}
fn change_complete(row: &DerivedChange) -> bool {
    row.inputs.len() <= REASONS
        && !truncated(row.change.title.text())
        && !row.change.detail.as_ref().is_some_and(|text| truncated(text.text()))
}
fn section(section: &CollectedWindowSection) -> Value {
    let complete = section.analysis.findings.len() <= ROWS
        && section.analysis.findings.iter().all(|finding| !truncated(&finding.title) && !truncated(&finding.summary))
        && section.comparison.changes.as_ref().is_none_or(|changes| {
            changes.queries.len() <= ROWS
                && !truncated(&changes.summary)
                && changes.queries.iter().all(|query| {
                    !truncated(&query.headline)
                        && !truncated(&query.text)
                        && !query.reason.as_deref().is_some_and(truncated)
                })
        });
    json!({"presentation_complete":complete,"analysis_id":section.analysis_id,"scope_id":section.scope_id,"population":section.population,
        "native_scope_qualified":section.native_scope_qualified,"observed":section.observed,
        "runtime_totals":section.analysis.runtime_totals,
        "findings_available":section.analysis.findings.len(),
        "findings":section.analysis.findings.iter().take(ROWS).map(|finding| json!({"id":finding.id,
            "title":preview(&finding.title),"summary":preview(&finding.summary)})).collect::<Vec<_>>(),
        "findings_omitted":section.analysis.findings.len().saturating_sub(ROWS),
        "comparison":section.comparison.changes.as_ref().map(|changes| json!({"source":changes.source,
            "baseline":changes.baseline,"recent":changes.recent,"baseline_total":changes.baseline_total,
            "recent_total":changes.recent_total,"summary":preview(&changes.summary),
            "queries_available":changes.queries.len(),"queries_omitted":changes.queries.len().saturating_sub(ROWS),
            "queries":changes.queries.iter().take(ROWS).map(|query| json!({"status":query.status,
                "headline":preview(&query.headline),"text":preview(&query.text),"baseline":query.baseline,
                "recent":query.recent,"reason":query.reason.as_deref().map(preview)})).collect::<Vec<_>>()}))})
}
