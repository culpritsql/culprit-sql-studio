//! A saved query history and its statement definitions, explained by the engine that declares the report.
use super::invalid;
use crate::{LocalCapturedAnalysis, LocalOwnQueryHistory};
use culprit_core::{
    EngineReportKind, collected_analysis::CollectedAnalysisRecord,
    retained_synthesis::operational_reports::explain_query_history, telemetry::TelemetryRecord,
};
use culprit_model::{Result, Roster, engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error};
use culprit_native_collector::collector::outbox::CompletedQueryHistory;
use culprit_protocol::{
    TelemetryStream,
    captured_snapshot::{
        CapturedReadRef, CapturedRecordReference, CapturedStreamRows,
        history::{
            ReferencedRuntime,
            definitions::{QueryDefinitionEvidence, ReferencedQueryDefinition},
        },
    },
    saved_report::{ReferencedWait, SavedQueryHistory, SavedQueryHistoryRows},
};

pub(super) fn explain(
    kind: EngineReportKind,
    capture: CompletedQueryHistory,
    roster: &Roster,
) -> Result<LocalCapturedAnalysis> {
    let unsupported = || DeliveryProblem::UnsupportedSchema.error();
    let declared = kind.query_history().ok_or_else(unsupported)?;
    let source = capture.source().clone();
    declared.accepts(&source.target)?;
    let owner = roster.require(&source.target.engine())?;
    let original = capture.capture().clone();
    let history = source.query_history().ok_or_else(invalid)?;
    let history_from = history.interval.from.clone();
    let history_until = history.interval.until.clone();
    let population_membership = history.population_catalog.as_ref().map(|catalog| catalog.membership.clone());
    let wait_capture = history.waits.as_ref().map(|semantics| (semantics.capture, semantics.coverage));
    let selected_rows = capture.captured_rows(declared.stream).ok_or_else(|| locate_error!(unsupported()))?;
    let selected_definitions = declared
        .related
        .and_then(culprit_protocol::saved_report::RetainedDefinition::for_primary)
        .filter(|kind| kind.is_query())
        .and_then(|_| capture.captured_rows(TelemetryStream::QueryDefinitions));
    let reference_coverage = capture.reference_coverage().clone();
    let collected_from = capture.collected_from().to_owned();
    let collected_until = capture.collected_until().to_owned();
    let bytes_read = capture.bytes_read();
    let records = capture
        .into_rows()
        .map(|(row, ordinal)| {
            Ok(CollectedAnalysisRecord {
                batch_id: row.batch_id.clone(),
                row_ordinal: ordinal.checked_add(1).ok_or_else(invalid)?,
                native_payload_sha256: row.payload_sha256()?.into(),
                row,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    culprit_evidence::original_projection::admit_records_in(&source, records.iter().map(|record| &record.row), roster)?;
    let read = CapturedReadRef::new(
        &source,
        original.capture.clone(),
        original.manifest_sha256.clone(),
        vec![CapturedStreamRows { stream: declared.stream, rows: selected_rows }],
    )?;
    let primary_binding = read.bind(&source)?;
    let runtime_rows;
    let wait_rows;
    let rows = match declared.stream {
        TelemetryStream::QueryRuntime => {
            runtime_rows = records
                .iter()
                .filter(|row| row.row.record.stream() == TelemetryStream::QueryRuntime)
                .map(|record| {
                    let TelemetryRecord::QueryRuntime(runtime) = &record.row.record else {
                        return Err(locate_error!(invalid()));
                    };
                    Ok(ReferencedRuntime { reference: primary_binding.analysis_reference(record)?, runtime })
                })
                .collect::<Result<Vec<_>>>()?;
            SavedQueryHistoryRows::Runtime(&runtime_rows)
        }
        TelemetryStream::QueryWaits => {
            wait_rows = records
                .iter()
                .filter(|row| row.row.record.stream() == TelemetryStream::QueryWaits)
                .map(|record| {
                    let TelemetryRecord::QueryWaits(wait) = &record.row.record else {
                        return Err(locate_error!(invalid()));
                    };
                    Ok(ReferencedWait { reference: primary_binding.analysis_reference(record)?, wait })
                })
                .collect::<Result<Vec<_>>>()?;
            SavedQueryHistoryRows::Waits(&wait_rows)
        }
        _ => return Err(unsupported()),
    };
    let definition_read;
    let definition_rows;
    let definitions = match selected_definitions {
        Some(selected_definitions) => {
            definition_read = CapturedReadRef::new(
                &source,
                original.capture,
                original.manifest_sha256,
                vec![CapturedStreamRows { stream: TelemetryStream::QueryDefinitions, rows: selected_definitions }],
            )?;
            let binding = definition_read.bind(&source)?;
            definition_rows = records
                .iter()
                .filter(|row| row.row.record.stream() == TelemetryStream::QueryDefinitions)
                .map(|row| {
                    let TelemetryRecord::QueryDefinition(definition) = &row.row.record else {
                        return Err(invalid());
                    };
                    let CapturedRecordReference::Diagnostic { reference } = binding.analysis_reference(row)? else {
                        return Err(invalid());
                    };
                    Ok(ReferencedQueryDefinition { reference: *reference, definition })
                })
                .collect::<Result<Vec<_>>>()?;
            Some(QueryDefinitionEvidence {
                source: &source,
                read: &definition_read,
                rows: &definition_rows,
                selected_rows: selected_definitions,
                read_complete: true,
            })
        }
        None => None,
    };
    let saved = SavedQueryHistory {
        source: &source,
        read: &read,
        reference_coverage: &reference_coverage,
        rows,
        selected_rows,
        read_complete: true,
        collected_from: Some(&collected_from),
        collected_until: Some(&collected_until),
        wait_capture,
    };
    let report = Box::new(explain_query_history(kind, &saved, definitions, EngineAccess::admitted(owner))?);
    Ok(LocalCapturedAnalysis::QueryHistory(Box::new(LocalOwnQueryHistory {
        engine: source.target.engine(),
        report,
        history_from,
        history_until,
        population_membership,
        collected_from,
        collected_until,
        bytes_read,
    })))
}
