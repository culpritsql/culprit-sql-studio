//! Original runtime and optional definitions keep independent authenticated source/row/read contexts.
use super::query_store_definitions::QueryStoreDefinitionCapture;
use super::{CollectionDescription, EvidenceCapture, Result, TelemetryRecord, invalid};
use crate::page_server_read_report::CollectedPageServerReadsAnalysis;
use culprit_core::analysis::page_server_reads::{PageServerReadEvidence, RuntimeEvidence};
use culprit_model::locate_error;
use culprit_protocol::TelemetryStream;
use culprit_protocol::captured_snapshot::CapturedReadRef;

pub fn page_server_reads(
    capture: &EvidenceCapture,
    definitions: Option<&EvidenceCapture>,
) -> Result<CollectedPageServerReadsAnalysis> {
    if let Some(definitions) = definitions {
        capture.check_shared_range(definitions)?;
    }
    let read = capture.history_read(TelemetryStream::QueryRuntime)?;
    let context = culprit_evidence::original_projection::context::from_capture(capture);
    let rows = original_rows(capture.source(), &read, &context.records)?;
    let definition_capture = definitions.map(QueryStoreDefinitionCapture::new).transpose()?;
    let report = culprit_core::analysis::page_server_reads::explain_archive(PageServerReadEvidence {
        source: capture.source(),
        read: &read,
        reference_coverage: capture.reference_coverage(),
        rows: &rows,
        selected_rows: capture.metrics().selected_rows,
        read_complete: capture.is_read_complete(),
        definitions: definition_capture.as_ref().map(QueryStoreDefinitionCapture::evidence),
    })?;
    Ok(CollectedPageServerReadsAnalysis {
        context,
        definition_context: definitions
            .map(|capture| Box::new(culprit_evidence::original_projection::context::from_capture(capture))),
        report,
    })
}

/// Warehouse and local owners pass the same unchanged canonical records to the one pure renderer.
pub fn original_rows<'a>(
    source: &CollectionDescription,
    read: &CapturedReadRef,
    records: impl IntoIterator<Item = &'a crate::collected_analysis::CollectedAnalysisRecord>,
) -> Result<Vec<RuntimeEvidence<'a>>> {
    let original = read.bind(source)?;
    records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::QueryRuntime(runtime) = &record.row.record else {
                return Err(locate_error!(invalid()));
            };
            Ok(RuntimeEvidence { reference: original.analysis_reference(record)?, runtime })
        })
        .collect()
}
