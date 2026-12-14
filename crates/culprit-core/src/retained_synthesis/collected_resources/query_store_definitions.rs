//! QueryDefinitions-only archive adapter shared by compiler and runtime statement links.
use super::{DeliveryProblem, EvidenceCapture, Result, TelemetryRecord, invalid};
use culprit_core::analysis::query_store_definitions::{QueryStoreDefinitionEvidence, QueryStoreDefinitionRecord};
use culprit_model::locate_error;
use culprit_protocol::TelemetryStream;
use culprit_protocol::captured_snapshot::CapturedReadRef;

pub(super) struct QueryStoreDefinitionCapture<'a> {
    capture: &'a EvidenceCapture,
    read: CapturedReadRef,
    rows: Vec<QueryStoreDefinitionRecord<'a>>,
}
impl<'a> QueryStoreDefinitionCapture<'a> {
    pub(super) fn new(capture: &'a EvidenceCapture) -> Result<Self> {
        let read = capture.history_read(TelemetryStream::QueryDefinitions)?;
        let rows = rows(capture)?;
        Ok(Self { capture, read, rows })
    }

    pub(super) fn evidence(&self) -> QueryStoreDefinitionEvidence<'_> {
        QueryStoreDefinitionEvidence {
            source: self.capture.source(),
            read: &self.read,
            rows: &self.rows,
            selected_rows: self.capture.metrics().selected_rows,
            read_complete: self.capture.is_read_complete(),
        }
    }
}

fn rows(capture: &EvidenceCapture) -> Result<Vec<QueryStoreDefinitionRecord<'_>>> {
    if capture.source().target.engine() != culprit_portable_roster::engine_ids::MSSQL {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    capture
        .records()
        .iter()
        .map(|record| {
            let TelemetryRecord::QueryDefinition(definition) = &record.row().record else {
                return Err(locate_error!(invalid()));
            };
            Ok(QueryStoreDefinitionRecord {
                reference: culprit_evidence::original_projection::references::from_record(capture, record)?,
                definition,
            })
        })
        .collect()
}
