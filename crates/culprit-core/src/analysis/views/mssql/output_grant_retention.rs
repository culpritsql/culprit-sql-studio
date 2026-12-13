//! Bind client-output-wait retention answers to the owner's pure interpreter.

use crate::{
    facts::{EngineFact, MssqlFact},
    telemetry::*,
};
use culprit_model::coverage::SourceOutcome;
use culprit_model::error_detail::CollectionStop;
use culprit_model::reports::memory_participants::MemoryParticipantMechanism;
use culprit_model::{Result, locate_error};
use culprit_mssql::request_work::memory::output_retention::{self as owner, RetentionOutcome};
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_protocol::NativeRecordIdentity;

pub fn explain(
    answer: &OutputGrantRetentionAnswer,
    read: &CapturedOperationalRead,
    source: Option<&SourceOutcome>,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<OutputGrantRetentionReport> {
    if !answer.is_valid()
        || !read.is_valid()
        || read.origin.capture != answer.result
        || crate::telemetry::request_memory_acquisition_context(&read.description)? != answer.result_context
        || read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.coverage_state()?
            != answer.source_state
    {
        return Err(locate_error!(invalid()));
    }
    let references = read.captured_references()?;
    let expected = answer.subject.iter().chain(&answer.peers).collect::<Vec<_>>();
    if references.iter().any(|reference| !expected.contains(&reference))
        || read.read_complete && references.len() != expected.len()
    {
        return Err(locate_error!(invalid()));
    }
    let grants = read
        .observations
        .iter()
        .map(|row| {
            let crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) = &row.body else {
                return Err(locate_error!(invalid()));
            };
            Ok(grant.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let expected_state =
        if read.read_complete { answer.source_state } else { culprit_model::coverage::SourceState::Partial };
    let fallback = SourceOutcome {
        source: culprit_model::SourceId::parse(&read.description.source)?,
        state: expected_state,
        reason: None,
    };
    if source.is_some_and(|outcome| outcome.source != fallback.source || outcome.state != expected_state) {
        return Err(locate_error!(invalid()));
    }
    let source = source.or(Some(&fallback));
    let memory = super::request_memory::explain_in(
        super::request_memory::RequestMemoryEvidence { context: &answer.result_context, observations: &grants },
        source,
        engine,
    )?;
    let subject_key = answer.subject.as_ref().and_then(|subject| {
        let NativeRecordIdentity::Operational { key, .. } = &subject.native_key else { return None };
        read.observations.iter().any(|row| &row.key == key).then(|| key.clone())
    });
    if let Some(key) = &subject_key {
        let grant = read
            .observations
            .iter()
            .find(|row| &row.key == key)
            .and_then(|row| {
                let crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) = &row.body
                else {
                    return None;
                };
                Some(grant.as_ref())
            })
            .ok_or_else(|| locate_error!(invalid()))?;
        if !answer.matches_subject_wait(grant.request.as_ref().and_then(|request| request.wait.as_ref())) {
            return Err(locate_error!(invalid()));
        }
    }
    let entry = subject_key.as_ref().and_then(|key| memory.entries.iter().find(|entry| &entry.observation_key == key));
    let (status, outcome) = if entry
        .is_some_and(|entry| entry.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait))
    {
        (OutputGrantRetentionStatus::Observed, RetentionOutcome::Observed)
    } else if entry.is_some() {
        (OutputGrantRetentionStatus::NotEstablished, RetentionOutcome::NotEstablished)
    } else {
        (OutputGrantRetentionStatus::ContextUnavailable, RetentionOutcome::ContextUnavailable)
    };
    let observed_words = if outcome == RetentionOutcome::Observed {
        let entry = entry.ok_or_else(|| locate_error!(invalid()))?;
        Some((&entry.explanation, &entry.investigation, &entry.verify))
    } else {
        None
    };
    let presentation = owner::render(
        outcome,
        observed_words,
        memory.limitations.clone(),
        read.read_complete,
        answer.original_wait_ms.as_deref(),
        answer.observed_output_wait_ms.as_deref(),
    );
    Ok(OutputGrantRetentionReport {
        status,
        subject_key,
        memory,
        summary: presentation.summary,
        investigation: presentation.investigation,
        verify: presentation.verify,
        limitations: presentation.limitations,
    })
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
