//! Native answers select already verified context for an incident explanation.
use super::{
    DiagnosticEpisode, Explanation, IncidentReferences, OriginalProjection, Result, Roster, TelemetryRecord, invalid,
    locate_error,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::{MssqlAnswer, PostgresAnswer, SourceReadAnswer, SourceReadFocus};
mod metadata_locks;
mod mssql;
mod postgres;
mod readable_secondary_recovery;

type AnswerCapture<'a> = culprit_evidence::original_projection::references::IndexedCapture<'a, TelemetryRecord>;

struct AnswerOriginals<'index, 'a> {
    result: &'index AnswerCapture<'a>,
    basis: Option<(&'a dyn OriginalProjection<NativeProjection>, usize)>,
}

pub fn append(
    originals: &IncidentReferences<'_>,
    episode: &DiagnosticEpisode,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    for (focus, answer) in episode.source_reads.initial_answers() {
        let Some(selected) = select_originals(originals, focus, answer)? else {
            if matches!(answer, SourceReadAnswer::Mysql(_)) {
                explanation
                    .limitations
                    .push(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context());
            }
            continue;
        };
        roster.admit_value(answer)?;
        if focus.output_request().is_some() {
            let Some((basis, position)) = selected.basis else { continue };
            let source = basis.source();
            let id = source.target.engine();
            let owner = roster.require(&id)?;
            if !focus.matches_original_in(source, basis.records()[position].row(), owner) {
                return Err(locate_error!(invalid()));
            }
        }
        let mut followup = Explanation::default();
        match answer {
            SourceReadAnswer::Mssql(value) => value.append_retained(focus, selected.result, roster, &mut followup),
            SourceReadAnswer::Mysql(value) => metadata_locks::append_context(
                &mut followup,
                selected.result.projection(),
                value.metadata_lock(),
                roster,
            ),
            SourceReadAnswer::Postgres(value) => {
                value.append_retained(selected.result, originals, episode, &mut followup)
            }
            SourceReadAnswer::ReadableSecondaryRecovery(value) => {
                followup = readable_secondary_recovery::explain(selected.result, value)?;
                Ok(())
            }
        }?;
        explanation.merge_followup(followup);
    }
    Ok(())
}

fn response_rows<'a>(
    result: &'a dyn OriginalProjection<NativeProjection>,
    focus: &SourceReadFocus,
) -> Result<Option<culprit_evidence::original_projection::references::AnswerRows<'a, TelemetryRecord>>> {
    culprit_evidence::original_projection::references::answer_rows::<
        crate::evidence::NativeRange,
        crate::telemetry::BuiltinCaptureFiles,
    >(result, focus)
}

/// Rebuild the answer only when both the exact basis and the whole response
/// were reopened. A gap can still leave individual checked rows usable.
pub(in crate::retained_synthesis::checks_synthesis) fn verify_answer(
    originals: &IncidentReferences<'_>,
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<()> {
    let Some(AnswerOriginals { result, basis }) = select_originals(originals, focus, answer)? else {
        return Ok(());
    };
    let result = result.projection();
    let Some(rows) = response_rows(result, focus)? else { return Ok(()) };
    let selected = rows.entries().collect::<Vec<_>>();
    let Some((basis, position)) = basis.filter(|_| rows.is_complete()) else {
        if let SourceReadAnswer::Mssql(value) = answer {
            value
                .verify_reopened_selection(focus, result.source(), &selected, rows.is_complete())
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
        }
        return Ok(());
    };
    let expected = focus
        .answer_from_originals(
            basis.source(),
            basis.records()[position].row(),
            result.source(),
            result.original(),
            &selected,
        )
        .map_err(|_| locate_error!(invalid()))?;
    if &expected != answer {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn select_originals<'index, 'a>(
    originals: &'index IncidentReferences<'a>,
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<Option<AnswerOriginals<'index, 'a>>> {
    let Some(result) = originals.capture(answer.result())? else { return Ok(None) };
    let Some(execution) =
        answer.retained_execution(focus, result.projection().source()).map_err(|_| locate_error!(invalid()))?
    else {
        return Err(locate_error!(invalid()));
    };
    let basis = originals.resolve(answer.basis())?;
    if let Some((basis, at)) = basis
        && !focus.matches_basis_structure(basis.source(), basis.records()[at].row(), &execution)
    {
        return Err(locate_error!(invalid()));
    }
    // RevisionEvidence walks every answer receipt, including unopened and superseded
    // stages. Selected answers consult only their own capture for any usable row.
    Ok(Some(AnswerOriginals { result, basis }))
}
