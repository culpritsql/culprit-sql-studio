use super::*;
use crate::MssqlCapturedAnalysis;
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedRecordReference, CapturedStreamRows};

use culprit_core::collected_analysis::CollectedAnalysisRecord;
use culprit_core::local_capture_analysis::MssqlCaptureAnalysis as Analysis;
pub(super) fn snapshot(
    capture: CompletedSnapshot,
    kind: Analysis,
    owner: culprit_model::Engine,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    match kind {
        Analysis::PoolSettings => explain_pool_settings(capture)
            .map(|read| LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::PoolSettings(Box::new(read)))),
        Analysis::WaitCounters => explain_wait_counters(capture)
            .map(|read| LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::WaitCounters(Box::new(read)))),
        Analysis::MemoryClerks => {
            let original = operational_original(capture)?;
            let report = Box::new(culprit_core::analysis::memory_clerks::explain_captured(original.read())?);
            Ok(LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::MemoryClerks(LocalMemoryClerks {
                original,
                report,
            })))
        }
        Analysis::HyperscaleLogComponents => {
            let original = operational_original(capture)?;
            let report =
                Box::new(culprit_core::analysis::hyperscale_log_components::explain_captured(original.read())?);
            Ok(LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::HyperscaleLogComponents(
                LocalHyperscaleLogComponents { original, report },
            )))
        }
        _ => snapshot_report(LocalCaptureAnalysisKind::Mssql(kind), operational_original(capture)?, owner, roster),
    }
}

pub(super) fn history(
    capture: CompletedQueryHistory,
    kind: Analysis,
    roster: &culprit_model::Roster,
) -> Result<LocalCapturedAnalysis> {
    match kind {
        Analysis::PageServerReads => explain_page_server_reads(capture, roster)
            .map(|read| LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::PageServerReads(read))),
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
}

fn explain_page_server_reads(
    capture: CompletedQueryHistory,
    roster: &culprit_model::Roster,
) -> Result<LocalPageServerReads> {
    let source = capture.source().clone();
    let original = capture.capture().clone();
    let history = source.query_history().ok_or_else(invalid)?;
    let history_from = history.interval.from.clone();
    let history_until = history.interval.until.clone();
    let population_membership = history.population_catalog.as_ref().map(|catalog| catalog.membership.clone());
    let selected_rows = capture.captured_rows(TelemetryStream::QueryRuntime).ok_or_else(invalid)?;
    let selected_definitions = capture.captured_rows(TelemetryStream::QueryDefinitions).ok_or_else(invalid)?;
    let reference_coverage = capture.reference_coverage().clone();
    let collected_from = capture.collected_from().into();
    let collected_until = capture.collected_until().into();
    let bytes_read = capture.bytes_read();
    let records = capture
        .into_rows()
        .map(|(row, ordinal)| {
            Ok(CollectedAnalysisRecord {
                batch_id: row.batch_id.clone(),
                row_ordinal: ordinal.checked_add(1).ok_or_else(invalid)?,
                native_payload_sha256: row.payload_sha256()?,
                row,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    culprit_evidence::original_projection::admit_records_in(&source, records.iter().map(|record| &record.row), roster)?;
    let read = CapturedReadRef::new(
        &source,
        original.capture.clone(),
        original.manifest_sha256.clone(),
        vec![CapturedStreamRows { stream: TelemetryStream::QueryRuntime, rows: selected_rows }],
    )?;
    let rows = original_rows(
        &source,
        &read,
        records.iter().filter(|row| row.row.record.stream() == TelemetryStream::QueryRuntime),
    )?;
    let definition_read = CapturedReadRef::new(
        &source,
        original.capture,
        original.manifest_sha256,
        vec![CapturedStreamRows { stream: TelemetryStream::QueryDefinitions, rows: selected_definitions }],
    )?;
    let binding = definition_read.bind(&source)?;
    let definitions = records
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
    let report = PageServerReadEvidence {
        source: &source,
        read: &read,
        reference_coverage: &reference_coverage,
        rows: &rows,
        selected_rows,
        read_complete: true,
        definitions: Some(QueryDefinitionEvidence {
            source: &source,
            read: &definition_read,
            rows: &definitions,
            selected_rows: selected_definitions,
            read_complete: true,
        }),
    }
    .explain()?;
    Ok(LocalPageServerReads {
        engine: source.target.engine(),
        report: Box::new(report),
        history_from,
        history_until,
        population_membership,
        collected_from,
        collected_until,
        bytes_read,
    })
}

fn explain_pool_settings(capture: CompletedSnapshot) -> Result<LocalPoolSettings> {
    let connection = capture.connection().into();
    let collected_from = capture.collected_from().into();
    let collected_until = capture.collected_until().into();
    let bytes_read = capture.bytes_read();
    let read = Box::new(capture.into_pool_settings_read()?);
    let report = Box::new(culprit_core::analysis::pool_settings::explain_captured(&read)?);
    Ok(LocalPoolSettings { connection, read, report, collected_from, collected_until, bytes_read })
}

fn explain_wait_counters(capture: CompletedSnapshot) -> Result<LocalWaitCounters> {
    let rows = capture
        .records()
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let TelemetryRecord::WaitCounter(row) = &record.record else { return Err(invalid()) };
            Ok((row.clone(), capture.reference(index)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let (rows, references) = rows.into_iter().unzip();
    let engine = capture.source().target.engine();
    let read = Box::new(capture.source().wait_counter_snapshot(rows, capture.is_read_complete())?);
    let report = Box::new(culprit_core::analysis::wait_counters::explain(&read, engine.clone())?);
    Ok(LocalWaitCounters {
        engine,
        read,
        report,
        references,
        collected_from: capture.collected_from().into(),
        collected_until: capture.collected_until().into(),
        bytes_read: capture.bytes_read(),
    })
}

fn explain_managed_instance_resources(
    captured: culprit_native_collector::collector::outbox::CompletedResourceSamples,
    roster: &culprit_model::Roster,
    route_engine: Option<&culprit_model::EngineId>,
) -> Result<crate::LocalManagedInstanceResources> {
    let connection = captured.connection().to_owned();
    let collected_from = captured.collected_from().to_owned();
    let collected_until = captured.collected_until().to_owned();
    let bytes_read = captured.bytes_read();
    let read = Box::new(captured.into_managed_instance_read()?);
    crate::local_captures::require_owner(&read.description.target.engine(), roster, route_engine)?;
    roster.admit_value(&read)?;
    let report = Box::new(read.verified_rows()?.explain());
    Ok(crate::LocalManagedInstanceResources { connection, read, report, collected_from, collected_until, bytes_read })
}

pub(super) fn resource_samples(
    analysis: LocalCaptureAnalysisKind,
    capture: culprit_native_collector::collector::outbox::CompletedResourceSamples,
    roster: &culprit_model::Roster,
    route_engine: Option<&culprit_model::EngineId>,
) -> Result<LocalCapturedAnalysis> {
    match analysis {
        LocalCaptureAnalysisKind::Mssql(Analysis::ManagedInstanceResources) => {
            Ok(LocalCapturedAnalysis::Mssql(MssqlCapturedAnalysis::ManagedInstanceResources(Box::new(
                explain_managed_instance_resources(capture, roster, route_engine)?,
            ))))
        }
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
}
