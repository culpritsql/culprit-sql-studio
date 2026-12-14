//! Imported artifact placement is separate from native feed authority and query causality.

use super::ImportedNativeEvents;
use super::*;
use culprit_core::ChangeEvent;
use culprit_model::plan::{NativeLogLimits, digest};
use culprit_model::{
    events::{EventKind, EventSource},
    i18n::MessageValue,
    message,
};
use culprit_mssql_portable::plan::ImportedEventDeadlock;
use culprit_mssql_portable::plan::MssqlExtendedEventKind;

pub(super) fn decode(input: &[u8], limits: NativeLogLimits, artifact: &str) -> DecodedLog {
    match culprit_mssql_portable::plan::events::parse_xml(input, limits) {
        Ok(batch) => project_batch(batch, artifact, false),
        Err(problem) => DecodedLog::stopped(problem, ImportedLogRows::Mssql(vec![])),
    }
}

pub(super) fn decode_xel(input: &[u8], limits: NativeLogLimits, artifact: &str) -> DecodedLog {
    match culprit_mssql_portable::plan::events::parse_xel(input, limits) {
        Ok(batch) => project_batch(batch, artifact, true),
        Err(problem) => DecodedLog::stopped(problem, ImportedLogRows::Mssql(vec![])),
    }
}

fn project_batch(
    batch: culprit_mssql_portable::plan::events::ParsedEventXml,
    artifact: &str,
    binary_xel: bool,
) -> DecodedLog {
    let mut timeline = vec![];
    let mut unplaced_positions = vec![];
    for row in &batch.records {
        if let Some(at) = &row.timestamp_utc {
            let subject = format!("{artifact}:{}", row.position);
            timeline.push(
                ChangeEvent::new(
                    EventKind::NativeEvent,
                    EventSource::ImportedArtifact,
                    &subject,
                    at,
                    match row.kind {
                        MssqlExtendedEventKind::Attention { .. } => message!("native_logs.mssql.attention.title"),
                        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => message!(
                            "native_logs.mssql.error.title",
                            number = MessageValue::Digits(number.to_string()),
                            severity = MessageValue::Count(severity as f64)
                        ),
                        MssqlExtendedEventKind::DeadlockReport { .. } => message!("native_logs.mssql.deadlock.title"),
                    },
                )
                .detail(if binary_xel {
                    message!("native_logs.mssql.xel_timeline.detail")
                } else {
                    message!("native_logs.mssql.timeline.detail")
                }),
            );
        } else {
            unplaced_positions.push(row.position);
        }
    }
    let deadlocks = batch
        .deadlocks
        .into_iter()
        .enumerate()
        .map(|(ordinal, (position, mut graph))| {
            // Artifact identity keeps distinct supplied positions; it is never a native occurrence/execution count.
            graph.id = digest(format!("imported-xe-graph-v1:{artifact}:{position}:{ordinal}").as_bytes());
            ImportedEventDeadlock { position, graph }
        })
        .collect();
    DecodedLog {
        observations: ImportedLogRows::Mssql(batch.records),
        issues: batch.issues,
        stopped: batch.stopped,
        records_examined: batch.records_examined,
        non_failure_records: 0,
        native_events: Some(ImportedNativeEvents {
            timeline,
            unplaced_positions,
            deadlocks,
            locations: batch.locations,
        }),
    }
}

pub(super) fn into_evidence(
    observations: Vec<culprit_mssql_portable::plan::MssqlExtendedEventObservation>,
    source: String,
    observed_from: String,
    observed_until: String,
) -> culprit_core::facts::EngineFact {
    use culprit_core::facts::{EngineFact, MssqlFact};
    use culprit_model::native_failures::NativeFailureBatch;

    EngineFact::Mssql(MssqlFact::ExtendedEvents(Box::new(NativeFailureBatch {
        source,
        observed_from,
        observed_until,
        resource: None,
        observations,
    })))
}

pub(super) fn project(
    evidence: &mut culprit_core::facts::EngineFact,
    disclosure: culprit_model::AdviceDisclosure,
) -> culprit_model::error::Result<()> {
    use culprit_core::facts::{EngineFact, MssqlFact};
    let EngineFact::Mssql(MssqlFact::ExtendedEvents(input)) = evidence else {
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
