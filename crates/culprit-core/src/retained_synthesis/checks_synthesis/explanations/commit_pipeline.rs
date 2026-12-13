//! Native stage words and selected producer candidates reuse the one pure view; no source acquisition/detector.
use super::{
    DefinitionPayload, DerivedCaller, DerivedIncidentQuery, DiagnosticEpisode, Explanation, OriginalProjection,
    ResolvedEngine, Result, TelemetryRecord, invalid, resolve,
};
use crate::DerivedQueryIdentity;
use crate::analysis::commit_pipeline::{Original, OriginalRow};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::queries;
use culprit_model::engine_access::EngineAccess;
use culprit_model::locate_error;
use culprit_model::plan::PayloadUnavailable;
use culprit_protocol::ActivityWaitClass;
use culprit_protocol::{DiagnosticCaptureRef, TelemetryStream};

pub fn append_in(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    owner: ResolvedEngine,
    explanation: &mut Explanation,
) -> Result<()> {
    append_impl(originals, episode, explanation, owner)
}

fn append_impl(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    explanation: &mut Explanation,
    owner: ResolvedEngine,
) -> Result<()> {
    let Some((basis, position)) = resolve(originals, &episode.first)? else { return Ok(()) };
    let TelemetryRecord::Activity(actor) = &basis.records()[position].row().record else { return Ok(()) };
    let saved_id = basis.source().target.engine();
    let access = EngineAccess::admitted(owner);
    access.require_owner(saved_id)?;
    let supported = actor.wait.as_ref().is_some_and(|wait| {
        wait.class == Some(ActivityWaitClass::LogRateGovernance)
            || wait
                .native_type
                .as_deref()
                .is_some_and(|native| crate::native_spec(owner).commit_wait_stage(native).is_some())
    });
    if !supported {
        return Ok(());
    };
    let inputs = inputs(originals, basis.original())?;
    let report = culprit_core::analysis::commit_pipeline::explain_in(&inputs, &episode.first, access)?;
    let Some(mechanism) = &report.mechanism else {
        explanation.limitations.push(report.summary.into_message());
        explanation.add_limits(report.limitations);
        return Ok(());
    };
    let mut projected = Explanation::words(mechanism, &report.investigation, &report.verify);
    projected.victim_summary = Some(report.summary.message());
    if let Some(query) = queries::from_record(basis, position)? {
        projected.affected.push(query);
    }
    for increase in &report.increases {
        let culprit_protocol::reports::commit_pipeline::CommitPipelineIncrease::TransactionLogBytes {
            before,
            after,
            actor: Some(producer),
            ..
        } = increase
        else {
            continue;
        };
        let Some((original, position)) = resolve(originals, &producer.reference)? else { continue };
        let TelemetryRecord::Activity(actor) = &original.records()[position].row().record else {
            return Err(locate_error!(invalid()));
        };
        if actor.key != producer.actor || actor.key.request.is_some() {
            return Err(locate_error!(invalid()));
        }
        projected.candidates.push(DerivedIncidentQuery {
            causal_role: None,
            identity: Some(DerivedQueryIdentity::Activity { actor: actor.key.clone(), statement: None }),
            // An idle session's previous batch is not the statement that produced this transaction's log.
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            caller: DerivedCaller::from_activity(actor, &producer.reference)?,
            evidence: vec![before.as_ref().clone(), after.as_ref().clone(), producer.reference.clone()],
        });
    }
    projected.add_limits(report.context_summaries);
    projected.add_limits(report.limitations);
    explanation.merge_followup(projected);
    Ok(())
}

// Keep the production and canonical-control inventory identical; unrelated catalogs are not commit context.
pub fn inputs<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    primary: &DiagnosticCaptureRef,
) -> Result<Vec<Original<'a>>> {
    originals
        .iter()
        .copied()
        .filter(|original| {
            original.original() == primary
                || original.source().observation.snapshot().is_some_and(|header| {
                    matches!(
                        header.dataset.stream(),
                        TelemetryStream::OperationalSamples | TelemetryStream::ReplicationSamples
                    )
                })
        })
        .map(|original| {
            Ok(Original {
                source: original.source(),
                original: original.original(),
                read_complete: original.is_read_complete(),
                rows: original
                    .records()
                    .iter()
                    .enumerate()
                    .map(|(position, row)| {
                        Ok(OriginalRow { record: &row.row().record, reference: original.reference(position)? })
                    })
                    .collect::<Result<Vec<_>>>()?,
            })
        })
        .collect()
}
