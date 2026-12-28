//! The saved row, request or definition carried by one test receipt.
use super::{MssqlActivityPoint, Row, Source};
use culprit_model::{
    CaptureIdentity, Engine, EngineId, EngineOwners, OwnerVisitor, OwnerWalkResult, Result,
    error_detail::DeliveryProblem,
};
use culprit_protocol::{
    CaptureExport, EXPORT_FORMAT_VERSION, ExportedRecord, NativeRecordIdentity, REPRESENTATION_VERSION, RetainedRecord,
    TelemetryStream, batch_id, capture_digest,
    captured_snapshot::{CapturedSource, CapturedStreamRows},
    own_cached_statements::{OwnDefinition, StatementRow},
    own_rows::StoredRow,
    query_definitions::QueryDefinition,
};
use serde::Serialize;

#[derive(Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Record {
    Sample(Row),
    Activity(Box<MssqlActivityPoint>),
    Definition(Box<QueryDefinition>),
}

impl EngineOwners<EngineId> for Record {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.claim(&crate::ID)
    }
}

impl From<Row> for Record {
    fn from(row: Row) -> Self {
        Self::Sample(row)
    }
}
impl From<MssqlActivityPoint> for Record {
    fn from(row: MssqlActivityPoint) -> Self {
        Self::Activity(Box::new(row))
    }
}
impl From<&QueryDefinition> for Record {
    fn from(row: &QueryDefinition) -> Self {
        Self::Definition(Box::new(row.clone()))
    }
}

impl CaptureExport for Record {
    type Source = Source;

    fn export(_: &Source, capture: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>> {
        let key = record.native_identity();
        let id = match &key {
            NativeRecordIdentity::Activity(activity) => capture_digest(activity)?,
            _ => capture_digest(&key)?,
        };
        Ok(ExportedRecord {
            format_version: EXPORT_FORMAT_VERSION,
            representation_version: REPRESENTATION_VERSION,
            capture: capture.clone(),
            batch_id: batch_id(&capture.observation_id, record.stream())?,
            record_id: Some(id.into()),
            record,
        })
    }

    fn export_in(source: &Source, capture: &CaptureIdentity, record: Self, _: Engine) -> Result<ExportedRecord<Self>> {
        Self::export(source, capture, record)
    }
}

impl RetainedRecord for Record {
    fn receipt_scope_id(source: &Source) -> Result<String> {
        match &source.activity {
            Some(original) => crate::test_support::activity::ActivityRecord::receipt_scope_id(original),
            None => capture_digest(source),
        }
    }
    fn declared_population(source: &Source) -> Option<CapturedStreamRows> {
        source.snapshot_population().ok()
    }
    fn source_owner(_: &Source) -> EngineId {
        crate::ID
    }
    fn stream(&self) -> TelemetryStream {
        self.native_identity().stream()
    }
    fn native_identity(&self) -> NativeRecordIdentity {
        match self {
            Self::Sample(row) => {
                NativeRecordIdentity::Operational { source: row.source.as_str().into(), key: row.key.clone() }
            }
            Self::Activity(row) => NativeRecordIdentity::Activity(row.key.clone()),
            Self::Definition(row) => NativeRecordIdentity::QueryDefinition(row.id.clone()),
        }
    }
    fn is_valid(&self) -> bool {
        match self {
            Self::Sample(row) => row.is_valid(),
            Self::Activity(row) => row.is_valid(),
            Self::Definition(row) => row.is_valid(),
        }
    }
    fn measurement_references_resolved(&self) -> Option<bool> {
        None
    }
    fn validate_retained(&self, source: &Source) -> Result<()> {
        if self.is_valid() && source.selected_streams()?.contains(&self.stream()) {
            Ok(())
        } else {
            Err(DeliveryProblem::Integrity.error())
        }
    }
}

impl StatementRow for Record {
    type Row = Row;
    type Fact = Row;
    fn measured(&self) -> Option<&Row> {
        match self {
            Self::Sample(row) => Some(row),
            _ => None,
        }
    }
    fn own_definition(&self) -> Option<OwnDefinition<'_, Row>> {
        None
    }
}
