//! Every finding has the answer to who or what is responsible. The rules for it belong to `culprit-checks`, and here they
//! get the rows of a scan or of the collector.
use super::Pipeline;
use crate::{Finding, Report, SnapshotDraft};
use culprit_checks::{
    case::{
        self,
        scan::{ScanEvidence, ScanRows},
    },
    work_share::room::make_room,
};
use culprit_model::Result;
use culprit_protocol::{
    DiagnosticEvidenceRef, Look,
    blocking::SeenWait,
    derived_diagnosis::{DefinedQuery, DerivedCase, participants::DerivedWhen, responsibility::Responsibility},
};

/// The case has the statement with its queries and shares, so the finding doesn't have them a second time. `seen` has the
/// waits that polls saw in the time of the finding.
pub(crate) fn with_its_case(
    mut finding: Finding,
    text: Option<DefinedQuery>,
    measured: Option<DiagnosticEvidenceRef>,
    looked_at: &DerivedWhen,
    rule: Responsibility,
    seen: &[SeenWait],
) -> Result<(Finding, DerivedCase)> {
    make_room(&mut finding, &case::has_room_for);
    let mut case = case::of_finding(&finding, &finding.facts.base, text, measured, looked_at, rule, seen)?;
    case.name_kept(seen.iter().map(|wait| &wait.capture));
    finding.facts.base.recorded_statement = None;
    finding.facts.base.query_part = None;
    finding.facts.base.query_share = None;
    Ok((finding, case))
}

/// The findings of a scan are saved with their report, so each one takes its case along. A finding is worth showing
/// without it, so a failure stands with the finding.
pub(super) fn answer(report: &mut Report, pipeline: &Pipeline, grammar: &culprit_model::GrammarProfile) {
    let mut findings = std::mem::take(&mut report.findings);
    for finding in &mut findings {
        match answered(finding, &report.snapshot, pipeline, grammar) {
            Ok(answered) => *finding = answered,
            Err(failed) => {
                finding.caveats.push(culprit_model::t!("view.case.scan.no_answer", reason = failed.message.as_str()));
            }
        }
    }
    report.findings = findings;
}

fn answered(
    finding: &Finding,
    snapshot: &SnapshotDraft,
    pipeline: &Pipeline,
    grammar: &culprit_model::GrammarProfile,
) -> Result<Finding> {
    let rule = pipeline.responsible(&finding.check)?;
    let look = Look::scan(&snapshot.id, &(&snapshot.server.database, &snapshot.identity))?;
    let rows = ScanRows {
        look: &look,
        taken_at: snapshot.taken_at.as_str(),
        workload: snapshot.workload.as_ref(),
        settings: &snapshot.settings,
        grammar,
    };
    let ScanEvidence { text, measured } = rows.evidence(finding, &finding.facts.base)?;
    // A scan looks once, so no poll saw anything for it.
    let (mut answered, case) = with_its_case(finding.clone(), text, measured, &rows.looked_at(), rule, &[])?;
    answered.facts.case = Some(Box::new(case));
    Ok(answered)
}
