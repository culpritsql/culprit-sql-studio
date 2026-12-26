//! Bind one canonical current-work point to its adverse activity request. Both live nomination and
//! replay use the same native selection, even when the question has no parallel exchange wait.
use super::{MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CurrentRequestWorkProfile, DiagnosticEpisode, DiagnosticOriginalRow,
    ExportedRecord, SourceReadFocus, SourceReadPrerequisite,
};
use culprit_model::Result;
use culprit_mssql::source_read::current_work::CurrentWorkSelection;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticEvidenceRef, own_followups::Nomination};

fn selected_work<'a>(
    question: MssqlQuestion,
    source: &'a CollectionDescription,
    record: &'a TelemetryRecord,
) -> Result<Option<(&'a ActivityRequestFocus, CurrentWorkSelection<'a>)>> {
    let Some((CurrentRequestWorkProfile::MssqlRequest, snapshot, result)) =
        source.observation.current_request_work_result()
    else {
        return Ok(None);
    };
    let TelemetryRecord::Operational(row) = record else { return Ok(None) };
    let Some(crate::facts::EngineFact::Mssql(fact)) = row.body.engine_fact() else { return Ok(None) };
    let Some(point) = fact.current_request_work() else { return Ok(None) };
    let Some(request) = result.focus.as_deref() else { return Ok(None) };
    if !row.fits_current_request_work_source(source) {
        return Ok(None);
    }
    let selection = CurrentWorkSelection::from_snapshot(
        question,
        snapshot,
        result.binding,
        result.membership,
        &point.work.current_plan,
    )?;
    Ok(selection.map(|selection| (request, selection)))
}

impl DiagnosticEpisode {
    pub(super) fn current_work_proof(
        &self,
        question: MssqlQuestion,
        source: &CollectionDescription,
        (reference, row): (&DiagnosticEvidenceRef, &ExportedRecord),
    ) -> Result<Option<Nomination<MssqlPrerequisite>>> {
        let Some((request, selection)) = selected_work(question, source, &row.record)? else { return Ok(None) };
        if !self.matches_current_request_work_focus(request) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        reference.validate_export(source, row)?;
        Ok(Some(Nomination {
            basis: request.parent.clone(),
            target: self.scope.target.clone(),
            proof: MssqlPrerequisite::from_selected_work(reference, request, selection),
        }))
    }
}

/// Whether this is the row of the request that the proof names. Another one with the same statement doesn't fit.
pub(super) fn names_work(
    proof: &MssqlPrerequisite,
    source: &CollectionDescription,
    row: &DiagnosticOriginalRow<'_>,
) -> bool {
    let Ok(Some((request, selection))) = selected_work(proof.question(), source, row.record) else { return false };
    *proof == MssqlPrerequisite::from_selected_work(row.reference, request, selection)
        && row.reference.validate_canonical_record(source, row.record).is_ok()
}

impl SourceReadFocus {
    pub fn asked_about(&self, source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> bool {
        matches!(&self.prerequisite, SourceReadPrerequisite::Mssql(proof) if names_work(proof, source, row))
    }
}
