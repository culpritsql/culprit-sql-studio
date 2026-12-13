//! Native answers select already verified context for an incident explanation.
use super::{
    DiagnosticEpisode, Explanation, OriginalProjection, Result, Roster, TelemetryRecord, invalid, locate_error, resolve,
};
use crate::evidence::NativeProjection;
use crate::telemetry::{
    CollectionDescription, MssqlAnswer, PostgresAnswer, SourceReadAnswer, SourceReadExecutionScope, SourceReadFocus,
    SourceReadStageState,
};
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
    originals: &[&dyn OriginalProjection<NativeProjection>],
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

pub(in crate::retained_synthesis::checks_synthesis) fn has_original(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<bool> {
    Ok(select_originals(originals, focus, answer)?.is_some())
}

fn select_originals<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<Option<AnswerOriginals<'a>>> {
    let mut matching = originals.iter().copied().filter(|original| original.capture() == &answer.result().capture);
    let Some(original) = matching.next() else {
        return Ok(None);
    };
    let source = original.source();
    if matching.next().is_some() || original.original() != answer.result() || !matches_result(focus, answer, source)? {
        return Err(locate_error!(invalid()));
    }
    let context = source.observation.execution_context().ok_or_else(|| locate_error!(invalid()))?;
    let execution =
        SourceReadExecutionScope::from_context(focus.question, context).map_err(|_| locate_error!(invalid()))?;
    let basis = resolve(originals, answer.basis())?;
    if let Some((basis, at)) = basis
        && !focus.matches_basis_structure(basis.source(), basis.records()[at].row(), &execution)
    {
        return Err(locate_error!(invalid()));
    }
    for reference in answer.references().filter(|reference| reference.capture == answer.result().capture) {
        // A selected original can still have a missing row. Individual answers decide whether
        // other independently authenticated rows are sufficient for their contribution.
        resolve(originals, reference)?;
    }
    Ok(Some(AnswerOriginals { result: original, basis }))
}

pub(in crate::retained_synthesis::checks_synthesis) fn matches_result(
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
    source: &CollectionDescription,
) -> Result<bool> {
    let Some(header) = source.observation.source_read_header() else { return Ok(false) };
    if !answer.matches_focus(focus)
        || header.focus_key != focus.key()?
        || source.observation.source_read_question() != Some(focus.question)
        || !source.observation.covers_request()
        || !SourceReadExecutionScope::from_context(focus.question, &header.execution)
            .is_ok_and(|execution| execution.matches_target(&focus.target))
    {
        return Ok(false);
    }
    if let SourceReadAnswer::Postgres(value) = answer {
        return Ok(value.matches_retained_result(source, &header.execution));
    }
    Ok(true)
}
