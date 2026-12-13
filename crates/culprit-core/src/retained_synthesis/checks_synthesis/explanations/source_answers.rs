//! Native answers select already verified context for an incident explanation.
use super::{
    DiagnosticEpisode, Explanation, IncidentReferences, OriginalProjection, Result, Roster, TelemetryRecord, invalid,
    locate_error,
};
use crate::evidence::NativeProjection;
use crate::telemetry::{MssqlAnswer, PostgresAnswer, SourceReadAnswer, SourceReadFocus, SourceReadStageState};
mod metadata_locks;
mod mssql;
mod postgres;
mod readable_secondary_recovery;

struct AnswerOriginals<'a> {
    result: &'a dyn OriginalProjection<NativeProjection>,
    basis: Option<(&'a dyn OriginalProjection<NativeProjection>, usize)>,
}

pub(in crate::retained_synthesis::checks_synthesis) fn selected(
    episode: &DiagnosticEpisode,
) -> impl Iterator<Item = (&SourceReadFocus, &SourceReadAnswer)> {
    episode.source_reads.iter().filter_map(|stage| match &stage.state {
        SourceReadStageState::Answered { answer } if episode.source_reads.get(stage.focus.question) == Some(stage) => {
            Some((&stage.focus, answer.as_ref()))
        }
        _ => None,
    })
}

pub(in crate::retained_synthesis::checks_synthesis) fn answered_stages(
    episode: &DiagnosticEpisode,
) -> impl Iterator<Item = (&SourceReadFocus, &SourceReadAnswer)> {
    episode.source_reads.iter().filter_map(|stage| match &stage.state {
        SourceReadStageState::Answered { answer } => Some((&stage.focus, answer.as_ref())),
        _ => None,
    })
}

pub fn append(
    originals: &IncidentReferences<'_>,
    episode: &DiagnosticEpisode,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    for (focus, answer) in selected(episode) {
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
            SourceReadAnswer::Mssql(value) => value.append_retained(originals, roster, &mut followup),
            SourceReadAnswer::Mysql(value) => {
                metadata_locks::append_context(&mut followup, selected.result, value.metadata_lock(), roster)
            }
            SourceReadAnswer::Postgres(value) => value.append_retained(originals, episode, &mut followup),
            SourceReadAnswer::ReadableSecondaryRecovery(value) => {
                readable_secondary_recovery::append(originals, value, &mut followup)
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
    if (basis.is_none() || !result.is_read_complete()) && !focus.selects_result_rows() {
        return Ok(());
    }
    let Some(rows) = culprit_evidence::original_projection::references::answer_rows::<
        crate::evidence::NativeRange,
        crate::telemetry::BuiltinCaptureFiles,
    >(result, focus)?
    else {
        return Ok(());
    };
    let Some((basis, position)) = basis.filter(|_| rows.is_complete()) else {
        if let SourceReadAnswer::Mssql(value) = answer {
            value.verify_selection(result.source(), &rows)?;
        }
        return Ok(());
    };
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

pub(in crate::retained_synthesis::checks_synthesis) fn has_original(
    originals: &IncidentReferences<'_>,
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<bool> {
    Ok(select_originals(originals, focus, answer)?.is_some())
}

fn select_originals<'a>(
    originals: &IncidentReferences<'a>,
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<Option<AnswerOriginals<'a>>> {
    let Some(original) = originals.capture(answer.result())? else { return Ok(None) };
    let Some(execution) = answer.retained_execution(focus, original.source()).map_err(|_| locate_error!(invalid()))?
    else {
        return Err(locate_error!(invalid()));
    };
    let basis = originals.resolve(answer.basis())?;
    if let Some((basis, at)) = basis
        && !focus.matches_basis_structure(basis.source(), basis.records()[at].row(), &execution)
    {
        return Err(locate_error!(invalid()));
    }
    for reference in answer.references().filter(|reference| reference.capture == answer.result().capture) {
        // A selected original can still have a missing row. Individual answers decide whether
        // other independently authenticated rows are sufficient for their contribution.
        originals.resolve(reference)?;
    }
    Ok(Some(AnswerOriginals { result: original, basis }))
}
