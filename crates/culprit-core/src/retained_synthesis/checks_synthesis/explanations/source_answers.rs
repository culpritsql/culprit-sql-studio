//! Native answers select already verified context for an incident explanation.
use super::{
    DiagnosticEpisode, Explanation, IncidentReferences, Result, Roster, TelemetryRecord, invalid, locate_error,
};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::{SourceReadAnswer, SourceReadFocus, shared_answer};
use culprit_checks::case::CaseExplanation;
use culprit_protocol::DiagnosticEvidenceRef;
mod metadata_locks;
mod mssql;
mod postgres;
mod readable_secondary_recovery;

type AnswerCapture<'a> = culprit_evidence::original_projection::references::IndexedCapture<'a, TelemetryRecord>;

/// What an answer says in the report of its incident. Only its own engine knows that.
trait ExplainedAnswer {
    fn explain(&self, verified: &VerifiedAnswer<'_, '_>) -> Result<Explanation>;
}

/// The capture of an answer that was verified, and what else an engine may need to explain it.
struct VerifiedAnswer<'index, 'a> {
    focus: &'index SourceReadFocus,
    result: &'index AnswerCapture<'a>,
    originals: &'index IncidentReferences<'a>,
    episode: &'index DiagnosticEpisode,
    roster: &'index Roster,
}

struct AnswerOriginals<'index, 'a> {
    result: &'index AnswerCapture<'a>,
    basis: Option<(&'a NativeProjection<'a>, usize)>,
}

pub fn append(
    originals: &IncidentReferences<'_>,
    episode: &DiagnosticEpisode,
    roster: &Roster,
    case: &mut CaseExplanation,
) -> Result<()> {
    for stage in episode.source_reads.initial() {
        let Some((focus, answer)) = stage.answered() else { continue };
        let Some(selected) = select_originals(originals, focus, answer)? else {
            if let Some(limitation) = crate::engines::native_spec_for_id(&episode.scope.target.engine())
                .incidents()
                .missing_read_limitation(answer)
            {
                case.add_limitation(limitation);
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
        let verified = VerifiedAnswer { focus, result: selected.result, originals, episode, roster };
        let mut followup = match answer {
            SourceReadAnswer::Mssql(value) => value.explain(&verified),
            SourceReadAnswer::Mysql(value) => value.explain(&verified),
            SourceReadAnswer::Postgres(value) => value.explain(&verified),
            SourceReadAnswer::ReadableSecondaryRecovery(value) => {
                readable_secondary_recovery::explain(verified.result, value)
            }
        }?;
        if stage.asked_as.is_some() {
            // The other session isn't part of this incident.
            followup.participants = Default::default();
            followup.limitations.extend(shared_answer(stage));
        }
        case.add(followup)?;
    }
    Ok(())
}

/// The row of an answer that its words quote, as the kind of fact it has to be. `None` when it can't be read anymore.
fn reopened<'a, T>(
    result: &AnswerCapture<'a>,
    reference: &DiagnosticEvidenceRef,
    select: impl FnOnce(&'a crate::ObservationBody) -> Option<&'a T>,
) -> Result<Option<&'a T>> {
    let Some(row) = result.record(reference)? else { return Ok(None) };
    row.operational().and_then(|point| select(&point.body)).map(Some).ok_or_else(|| locate_error!(invalid()))
}

/// An answer that carries its rows itself is explained only while each of them can still be read.
fn while_readable<'r>(
    result: &AnswerCapture<'_>,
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
