//! The host's half of how a report explains an answer: it opens the captures again and checks them against the answer.
//! What the answer says is its owner's.
use super::{
    Answer, DiagnosticEpisode, Explanation, IncidentReferences, Result, Roster, TelemetryRecord, invalid, locate_error,
};
use crate::evidence::NativeProjection;
use crate::facts::EngineFact;
use crate::retained_synthesis::{activity, remap_integrity};
use crate::telemetry::{ActivityFrameEvidence, IncidentJournal, SourceReadAnswer, SourceReadFocus, shared_answer};
use culprit_checks::case::CasePart;
use culprit_evidence::original_projection::reopened::ReopenedOriginal;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    own_explanations::{Reopened, ReportHost, ReportsSessions},
    own_followups::FollowupRecord,
    own_rows::Lends,
    source_read::{ObservationOrdinal, ReadFocus},
};
mod mssql;
mod readable_secondary_recovery;

type AnswerCapture<'r> = ReopenedOriginal<'r, TelemetryRecord>;

impl ReportHost for IncidentJournal {
    type Original<'r> = AnswerCapture<'r>;
}

impl ReportsSessions for IncidentJournal {
    fn with_sessions<T>(
        capture: AnswerCapture<'_>,
        roster: &Roster,
        read: impl FnOnce(&ActivityFrameEvidence<'_>) -> Result<T>,
    ) -> Result<T> {
        let recorded = activity::recorded(capture.projection())?;
        let (_, sessions) = activity::blocking(&recorded, roster)?;
        read(&sessions)
    }
}

struct AnswerOriginals<'r> {
    result: AnswerCapture<'r>,
    basis: Option<(&'r NativeProjection<'r>, usize)>,
}

/// Every question that was answered for itself. An answer that can't be used costs none of the others.
pub(super) fn append(
    originals: &IncidentReferences<'_>,
    episode: &DiagnosticEpisode,
    roster: &Roster,
    case: &mut Answer,
) -> Result<()> {
    let captures = originals.reopened();
    let mut questions = Vec::new();
    let mut answers = Vec::new();
    for stage in episode.source_reads.iter() {
        let Some((focus, answer)) = stage.answered() else {
            questions.push((&stage.focus.prerequisite, None));
            continue;
        };
        let part = CasePart::LaterAnswer(focus.question.without_answer());
        let selected = case.part(part, select_originals(originals, focus, answer))?;
        let is_here = selected.as_ref().is_some_and(Option::is_some);
        questions.push((&focus.prerequisite, is_here.then_some(answer)));
        // A later answer to the same question belongs to the first one.
        if stage.focus.observation_ordinal() == ObservationOrdinal::Initial
            && let Some(selected) = selected
        {
            answers.push((stage, focus, answer, selected));
        }
    }
    for (stage, focus, answer, selected) in answers {
        let Some(selected) = selected else {
            if let Some(limitation) = answer.without_capture() {
                case.case.add_limitation(limitation);
            }
            continue;
        };
        let explained = || {
            roster.admit_value(answer)?;
            if focus.output_request().is_some() {
                let Some((basis, position)) = selected.basis else { return Ok(None) };
                let source = basis.source();
                let id = source.target.engine();
                let owner = roster.require(&id)?;
                if !focus.matches_original_in(source, basis.records()[position].row(), owner) {
                    return Err(locate_error!(invalid()));
                }
            }
            let reopened = Reopened {
                proof: &focus.prerequisite,
                read: selected.result,
                questions: questions.clone(),
                captures: &captures,
                roster,
            };
            let mut followup = answer.explained(&reopened).ok_or_else(|| locate_error!(invalid()))??;
            if stage.asked_as.is_some() {
                // The other session isn't part of this incident.
                followup.participants = Default::default();
                followup.limitations.extend(shared_answer(stage));
            }
            Ok(Some(followup))
        };
        let said = explained();
        case.add(CasePart::LaterAnswer(focus.question.without_answer()), said)?;
    }
    Ok(())
}

/// The row of an answer that its words quote, as the kind of fact it has to be. `None` when it can't be read anymore.
fn row_of<'a, T>(
    result: AnswerCapture<'a>,
    reference: &DiagnosticEvidenceRef,
    select: impl FnOnce(&'a crate::ObservationBody) -> Option<&'a T>,
) -> Result<Option<&'a T>> {
    let Some(row) = result.record(reference)? else { return Ok(None) };
    row.operational().and_then(|point| select(&point.body)).map(Some).ok_or_else(|| locate_error!(invalid()))
}

/// As [`row_of`], in whichever kind of record the engine keeps its fact.
fn own_fact_of<'a, Own>(result: AnswerCapture<'a>, reference: &DiagnosticEvidenceRef) -> Result<Option<&'a Own>>
where
    EngineFact: Lends<Own>,
{
    let Some(row) = result.record(reference)? else { return Ok(None) };
    let fact = FollowupRecord::<IncidentJournal>::own_fact(row).and_then(Lends::lend);
    fact.map(Some).ok_or_else(|| locate_error!(invalid()))
}

/// An answer that carries its rows itself is explained only while each of them can still be read.
fn while_readable<'r>(
    result: AnswerCapture<'_>,
    rows: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>,
    explain: impl FnOnce() -> Explanation,
) -> Result<Explanation> {
    for row in rows {
        if result.record(row)?.is_none() {
            return Ok(Explanation::default());
        }
    }
    Ok(explain())
}

fn response_rows<'a>(
    result: &'a NativeProjection<'a>,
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
        return answer
            .verify_reopened_selection(focus, result.source(), &selected, rows.is_complete())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)));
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

fn select_originals<'r>(
    originals: &'r IncidentReferences<'_>,
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<Option<AnswerOriginals<'r>>> {
    let Some(result) = originals.capture(answer.result())? else { return Ok(None) };
    let result = originals.reopen(result.projection());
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
