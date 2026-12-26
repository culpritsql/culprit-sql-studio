//! Bind one canonical current-work point to its adverse activity request. Both live nomination and
//! replay use the same native selection, even when the question has no parallel exchange wait.
use super::{MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::source_read::invalid;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CurrentRequestWorkProfile, DiagnosticEpisode, DiagnosticOriginalRow,
    ExportedRecord, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
};
use culprit_model::Result;
use culprit_mssql::source_read::current_work::CurrentWorkSelection;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::DiagnosticEvidenceRef;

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

impl SourceReadFocus {
    pub(in crate::telemetry::source_read) fn from_current_work(
        question: MssqlQuestion,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        let Some((request, selection)) = selected_work(question, source, &row.record)? else {
            return Ok(None);
        };
        if !episode.matches_current_request_work_focus(request) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        reference.validate_export(source, row)?;
        let focus = Self {
            basis: Box::new(request.parent.clone()),
            target: episode.scope.target.clone(),
            question: SourceReadQuestion::Mssql(question),
            prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::from_selected_work(
                reference, request, selection,
            )),
        };
        Ok(Some(focus))
    }

    pub(super) fn matches_current_work_input(
        &self,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> bool {
        let TelemetryRecord::Activity(original) = &original_row.record else { return false };
        let ([row], Some(request)) = (rows, source.focus()) else { return false };
        self.matches_original(original_source, original_row)
            && request.matches_parent(original_source, original, &self.basis)
            && self.asked_about(source, row)
    }

    /// Whether this is the row of the request that the question names. Another one with the same statement doesn't fit.
    pub fn asked_about(&self, source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> bool {
        let SourceReadQuestion::Mssql(question) = self.question else { return false };
        let Ok(Some((request, selection))) = selected_work(question, source, row.record) else { return false };
        let named = MssqlPrerequisite::from_selected_work(row.reference, request, selection);
        self.prerequisite == SourceReadPrerequisite::Mssql(named)
            && row.reference.validate_canonical_record(source, row.record).is_ok()
    }
}
