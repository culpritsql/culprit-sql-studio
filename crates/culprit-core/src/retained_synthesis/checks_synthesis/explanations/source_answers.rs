//! Native answers select already verified context for an incident explanation.
use super::{
    DiagnosticEpisode, Explanation, IncidentReferences, OriginalProjection, Result, Roster, TelemetryRecord, invalid,
    locate_error,
};
use crate::evidence::NativeProjection;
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
            SourceReadAnswer::Mssql(value) => value.append_retained(selected.result, roster, &mut followup),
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
                readable_secondary_recovery::append(selected.result, value, &mut followup)
            }
        }?;
        explanation.merge_followup(followup);
    }
    Ok(())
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
    let response_rows = || {
        culprit_evidence::original_projection::references::answer_rows::<
            crate::evidence::NativeRange,
            crate::telemetry::BuiltinCaptureFiles,
        >(result, focus)
    };
    let Some((basis, position)) = basis.filter(|_| result.is_read_complete()) else {
        match answer {
            SourceReadAnswer::Mssql(MssqlAnswer::QueryCompilation(answer)) => {
                if let Some(rows) = response_rows()? {
                    mssql::query_compilation::verify_selection(answer, result.source(), &rows)?;
                }
            }
            SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(answer)) => {
                if let Some(rows) = response_rows()? {
                    mssql::output_grant::verify_selection(answer, focus, result.source(), &rows)?;
                }
            }
            _ => {}
        }
        return Ok(());
    };
    let Some(rows) = response_rows()? else { return Ok(()) };
    let selected = rows.entries().collect::<Vec<_>>();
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
