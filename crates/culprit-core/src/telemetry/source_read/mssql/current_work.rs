//! Bind one canonical current-work point to its adverse activity request. Both live nomination and
//! replay use the same native selection, even when the question has no parallel exchange wait.
use super::{CurrentExecutionPrerequisite, MssqlPrerequisite, TelemetryRecord};
use crate::telemetry::source_read::{invalid, receipts::verify_export};
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CurrentRequestWorkProfile, DiagnosticEpisode, DiagnosticReport,
    DiagnosticSignal, ExportedRecord, SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion,
    mssql_request_work_fits_source,
};
use culprit_model::Result;
use culprit_mssql::source_read::current_work::CurrentWorkSelection;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{ActivityCondition, DiagnosticEvidenceRef, DiagnosticLifecycle};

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
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CurrentRequestWork(
                point,
            ))),
        ..
    }) = record
    else {
        return Ok(None);
    };
    let Some(request) = result.focus.as_deref() else { return Ok(None) };
    if !mssql_request_work_fits_source(point, source) {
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

impl SourceReadPrerequisite {
    fn from_selected_work(
        receipt: &DiagnosticEvidenceRef,
        request: &ActivityRequestFocus,
        selection: CurrentWorkSelection<'_>,
    ) -> Self {
        let observation = Box::new(receipt.clone());
        Self::Mssql(match selection {
            CurrentWorkSelection::ExecutionProfile { work_until } => {
                MssqlPrerequisite::ObservedCurrentExecutionRequest(CurrentExecutionPrerequisite {
                    observation,
                    request: Box::new(request.clone()),
                    observed_until: work_until.into(),
                    exchange_wait: CurrentExecutionPrerequisite::exchange(request),
                })
            }
            CurrentWorkSelection::RelationalInput { cache, cache_from, cache_until } => {
                MssqlPrerequisite::ObservedCurrentRequestPlan {
                    observation,
                    context: Box::new(cache.clone()),
                    observed_from: cache_from.into(),
                    observed_until: cache_until.into(),
                }
            }
        })
    }
}

impl SourceReadFocus {
    pub(super) fn from_current_work(
        question: MssqlQuestion,
        episode: &DiagnosticEpisode,
        source: &CollectionDescription,
        reference: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<Self>> {
        if !episode.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let selected = SourceReadQuestion::Mssql(question);
        if episode.lifecycle == DiagnosticLifecycle::Resolved && selected.requires_live_episode()
            || episode.source_reads.get(selected).is_some()
            || !matches!(episode.signal, DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. })
            || !matches!(&episode.report, Some(DiagnosticReport::CurrentRequestWork { observation }) if observation == reference)
        {
            return Ok(None);
        }
        let Some((request, selection)) = selected_work(question, source, &row.record)? else {
            return Ok(None);
        };
        if !episode.matches_current_request_work_focus(request) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        verify_export(source, reference, row)?;
        let focus = Self {
            basis: Box::new(request.parent.clone()),
            target: episode.scope.target.clone(),
            question: selected,
            prerequisite: SourceReadPrerequisite::from_selected_work(reference, request, selection),
        };
        if !focus.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Some(focus))
    }

    pub(super) fn matches_current_work_input<'a>(
        &self,
        original_source: &CollectionDescription,
        original_row: &ExportedRecord,
        source: &CollectionDescription,
        rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
    ) -> bool {
        let SourceReadQuestion::Mssql(question) = self.question else { return false };
        let TelemetryRecord::Activity(original) = &original_row.record else { return false };
        let mut rows = rows.into_iter();
        let (Some((reference, row)), None) = (rows.next(), rows.next()) else { return false };
        if self.prerequisite.observation() != Some(reference) || !self.matches_original(original_source, original_row) {
            return false;
        }
        let record = TelemetryRecord::Operational(row.clone());
        let Ok(Some((request, selection))) = selected_work(question, source, &record) else { return false };
        request.matches_parent(original_source, original, &self.basis)
            && reference.validate_canonical_record(source, &record).is_ok()
            && self.prerequisite == SourceReadPrerequisite::from_selected_work(reference, request, selection)
    }
}
