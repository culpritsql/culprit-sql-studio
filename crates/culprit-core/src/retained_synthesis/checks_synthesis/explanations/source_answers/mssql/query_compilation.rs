//! Retained Query Store compilation totals supply bounded per-query compiler context and limitations,
//! never a historical execution's caller, runtime inputs or a harmful plan-reuse verdict.
use super::super::{Explanation, OriginalProjection, Result, Roster, TelemetryRecord, invalid, resolve};
use crate::EngineAccess;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::t;
use crate::telemetry::{QueryCompilationAnswer, QueryCompilationSelection};
use culprit_core::analysis::compilation::CompilationEvidence;
use culprit_model::SourceState;
use culprit_model::locate_error;

pub fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    answer: &QueryCompilationAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    if !answer.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let Some(result_original) =
        originals.iter().copied().find(|candidate| candidate.capture() == &answer.result.capture)
    else {
        return Ok(());
    };
    if result_original.original() != &answer.result
        || result_original.source().observation.execution_context() != Some(&answer.result_context)
    {
        return Err(locate_error!(invalid()));
    }
    let read = crate::retained_synthesis::original_projection::operational_read(result_original)?;
    let outcome = super::super::super::source(&read, crate::source_id::QUERY_COMPILATION)?;
    let context = result_original.source().snapshot_read_context()?;
    let observations = read.observations.iter().collect::<Vec<_>>();
    let engine = EngineAccess::admitted(roster.require(&context.target.engine())?);
    let report = culprit_core::analysis::compilation::explain(CompilationEvidence {
        engine,
        context: Some(&context),
        observations: &observations,
        source: Some(&outcome),
        definitions: None,
    })
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;

    match &answer.selection {
        QueryCompilationSelection::Observed { observation, counters } => {
            let Some((selected, position)) = resolve(originals, observation)? else { return Ok(()) };
            if selected.original() != result_original.original() {
                return Err(locate_error!(invalid()));
            }
            let TelemetryRecord::Operational(point) = &selected.records()[position].row().record else {
                return Err(locate_error!(invalid()));
            };
            if point.key != counters.observation_key {
                return Err(locate_error!(invalid()));
            }
            let entry = report
                .entries
                .iter()
                .find(|entry| entry.observation_key == point.key)
                .ok_or_else(|| locate_error!(invalid()))?;
            explanation.mechanism = Some(entry.explanation.clone());
            explanation.action = Some(entry.investigation.clone());
            explanation.verify = Some(entry.verify.clone());
            for limitation in report.limitations {
                push_once(&mut explanation.limitations, limitation);
            }
        }
        QueryCompilationSelection::NotObserved | QueryCompilationSelection::IncarnationChanged => match outcome.state {
            SourceState::Partial => {
                push_once(&mut explanation.limitations, t!("view.compilation.limit.source_partial"));
            }
            SourceState::Unavailable | SourceState::NotApplicable => {
                push_once(&mut explanation.limitations, t!("view.compilation.limit.source_unavailable"));
            }
            SourceState::Collected | SourceState::Empty => (),
        },
    }
    Ok(())
}

fn push_once(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}
