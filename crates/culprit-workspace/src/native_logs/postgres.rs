//! Existing PostgreSQL structured decoder, isolated from the source-free XML intake.

#[cfg(feature = "postgres")]
use super::*;
use culprit_model::plan::{NativeLogIssue, NativeLogLimits, NativeLogProblem};
#[cfg(feature = "postgres")]
use culprit_postgres_provider::structured_logs::{self, ParsedLogBatch, PostgresLogFormat};

#[cfg(feature = "postgres")]
pub(super) fn decode(input: &[u8], format: NativeLogFormat, limits: NativeLogLimits, complete: bool) -> DecodedLog {
    let format = match format {
        NativeLogFormat::PostgresJson => PostgresLogFormat::Json,
        NativeLogFormat::PostgresCsv13 => PostgresLogFormat::Csv13,
        NativeLogFormat::PostgresCsv => PostgresLogFormat::Csv,
        NativeLogFormat::MssqlExtendedEventsXml | NativeLogFormat::MssqlExtendedEventsXel => {
            unreachable!("closed MSSQL Extended Events dispatch")
        }
    };
    let parsed = if complete {
        structured_logs::parse(input, format, limits)
    } else {
        structured_logs::parse_prefix(input, format, limits).map(|page| page.batch)
    };
    match parsed {
        Ok(batch) => safe_rows(batch),
        Err(problem) => DecodedLog::stopped(problem, DecodedObservations::Postgres(vec![])),
    }
}
#[cfg(feature = "postgres")]
fn safe_rows(batch: ParsedLogBatch) -> DecodedLog {
    let mut issues = batch.issues;
    let mut observations = vec![];
    for row in batch.records {
        let position = row.position;
        match row.into_observation() {
            Ok(row) => observations.push(row),
            Err(_) => issues.push(NativeLogIssue { position, problem: NativeLogProblem::NativeShape }),
        }
    }
    issues.sort_by_key(|issue| issue.position);
    DecodedLog {
        observations: DecodedObservations::Postgres(observations),
        issues,
        stopped: batch.stopped,
        records_examined: batch.records_examined,
        non_failure_records: batch.non_failure_records,
        native_events: None,
    }
}

pub(super) fn project(
    evidence: &mut culprit_core::facts::EngineFact,
    disclosure: culprit_model::AdviceDisclosure,
) -> culprit_model::error::Result<()> {
    use culprit_core::facts::{EngineFact, PostgresFact};
    let EngineFact::Postgres(PostgresFact::LogFailures(input)) = evidence else {
        return Err(super::invalid_capture());
    };
    if input.resource.is_some() {
        return Err(super::invalid_capture());
    }
    if !disclosure.allows_original() {
        input.redact_for_sharing();
    }
    Ok(())
}

#[cfg(feature = "postgres")]
pub(super) fn into_fact(
    observations: Vec<culprit_core::telemetry::PostgresLogFailureObservation>,
    source: String,
    observed_from: String,
    observed_until: String,
) -> culprit_core::facts::EngineFact {
    use culprit_core::{
        facts::{EngineFact, PostgresFact},
        telemetry::PostgresLogFailuresSnapshot,
    };
    EngineFact::Postgres(PostgresFact::LogFailures(Box::new(PostgresLogFailuresSnapshot {
        source,
        observed_from,
        observed_until,
        resource: None,
        observations,
    })))
}
