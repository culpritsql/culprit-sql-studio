//! Every finding has the answer to who or what is responsible. The rules for it belong to `culprit-checks`, and here they
//! get the rows of a scan or of the collector.
use crate::{Finding, Report};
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
    derived_diagnosis::{DefinedQuery, DerivedCase, participants::DerivedWhen},
};

/// The case has the statement with its queries and shares, so the finding doesn't have them a second time.
pub(crate) fn with_its_case(
    mut finding: Finding,
    text: Option<DefinedQuery>,
    measured: Option<DiagnosticEvidenceRef>,
    looked_at: &DerivedWhen,
) -> Result<(Finding, DerivedCase)> {
    make_room(&mut finding, &case::has_room_for);
    let case = case::of_finding(&finding, &finding.facts.base, text, measured, looked_at)?;
    finding.facts.base.recorded_statement = None;
    finding.facts.base.query_had_the_trouble = false;
    Ok((finding, case))
}

/// The findings of a scan are saved with their report, so each one takes its case along.
pub(super) fn answer(report: &mut Report, grammar: &culprit_model::GrammarProfile) -> Result<()> {
    if report.findings.is_empty() {
        return Ok(());
    }
    let snapshot = &report.snapshot;
    let look = Look::scan(&snapshot.id, &(&snapshot.server.database, &snapshot.identity), snapshot)?;
    let rows = ScanRows {
        look: &look,
        taken_at: snapshot.taken_at.as_str(),
        workload: snapshot.workload.as_ref(),
        settings: &snapshot.settings,
        grammar,
    };
    let looked_at = rows.looked_at();
    for finding in &mut report.findings {
        let ScanEvidence { text, measured } = rows.evidence(finding, &finding.facts.base)?;
        let (mut answered, case) = with_its_case(finding.clone(), text, measured, &looked_at)?;
        answered.facts.case = Some(Box::new(case));
        *finding = answered;
    }
    Ok(())
}
