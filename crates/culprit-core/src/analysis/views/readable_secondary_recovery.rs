//! Pure interpretation of authenticated native recovery context. Long-running reads and aggregate deltas are not causes.
use crate::{
    ObservationBody,
    facts::{EngineFact, MssqlFact, PostgresFact},
    telemetry::*,
};
use culprit_model::{Result, locate_error};

pub fn explain(
    answer: &ReadableSecondaryRecoveryAnswer,
    observation: Option<&crate::Observation>,
) -> Result<ReadableSecondaryRecoveryReport> {
    if !answer.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut report = ReadableSecondaryRecoveryReport {
        source_state: answer.source_state,
        summary: crate::t!("view.secondary_recovery.unavailable"),
        investigation: crate::t!("view.secondary_recovery.action_unknown"),
        verify: crate::t!("view.secondary_recovery.verify"),
        readers: vec![],
        conflict_changes: vec![],
        limitations: vec![
            crate::t!("view.secondary_recovery.limit.cause"),
            crate::t!("view.secondary_recovery.limit.sql"),
            crate::t!("view.secondary_recovery.limit.endpoints"),
        ],
    };
    if answer.source_state == crate::SourceState::Partial {
        report.limitations.push(crate::t!("view.secondary_recovery.limit.partial"));
    }
    let Some(observation) = observation else { return Ok(report) };
    if !observation.is_valid() || !answer.matches_observation(observation) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let request_end = match &observation.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::ReadableSecondaryRecovery(point))) => {
            if !point.matches_answer(answer) {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            report.readers = point.native_blocking_readers();
            report.conflict_changes = point.conflict_changes()?;
            if point.before.is_some() && point.after.is_some() {
                use culprit_postgres_knowledge::secondary_recovery as view;
                report.summary = view::summary();
                report.investigation = view::investigation();
                report.limitations.extend(view::limitations(&report.conflict_changes));
            }
            point.request_end
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ReadableSecondaryRecovery(point))) => {
            if !point.matches_answer(answer) {
                return Err(locate_error!(CollectionStop::InvalidPage.error()));
            }
            report.readers = point.native_blocking_readers();
            if point.before.is_some() && point.after.is_some() {
                report.summary = culprit_mssql::secondary_recovery::summary();
                report.investigation = culprit_mssql::secondary_recovery::investigation();
            }
            point.request_end
        }
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    };
    if request_end != BlockingRequestState::SameStatement {
        report.limitations.push(crate::t!("view.secondary_recovery.limit.request"));
    }
    if report.readers.is_empty() {
        report.limitations.push(crate::t!("view.secondary_recovery.limit.owner"));
    }
    Ok(report)
}

pub(super) fn answer_reasons(answer: &ReadableSecondaryRecoveryAnswer) -> Vec<String> {
    vec![
        crate::t!("view.secondary_recovery.question"),
        if answer.observation.is_some() {
            crate::t!("view.secondary_recovery.retained")
        } else {
            crate::t!("view.secondary_recovery.unavailable")
        },
        crate::t!("view.secondary_recovery.limit.cause"),
    ]
}
