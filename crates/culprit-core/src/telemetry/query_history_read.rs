//! One closed original-history carrier for native runtime and wait fragments; no live-source authority.
#[cfg(test)]
export_bindings!(QueryHistoryFragment, CapturedQueryHistoryRow, CapturedQueryHistoryRead, RecordedQueryHistoryRead,);

use super::{
    CapturedReadRef, CapturedRecordReference, CollectionDescription, Deserialize, ExportedRecord, Result,
    RuntimeMeasurement, Serialize, TS, TelemetryRecord,
};
use culprit_model::{error_detail::CollectionStop, runtime_measurement::WaitMeasurement, time::ObservationBounds};
use culprit_protocol::{CollectionTarget, ReferenceCoverage, SourcePartition, TelemetryStream};
use std::collections::BTreeSet;

pub const MAX_CAPTURED_QUERY_HISTORY_ROWS: usize = 100_000;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum QueryHistoryFragment {
    Runtime(Box<RuntimeMeasurement>),
    Waits(Box<WaitMeasurement>),
}
impl QueryHistoryFragment {
    pub fn stream(&self) -> TelemetryStream {
        match self {
            Self::Runtime(_) => TelemetryStream::QueryRuntime,
            Self::Waits(_) => TelemetryStream::QueryWaits,
        }
    }
    pub fn runtime(&self) -> Option<&RuntimeMeasurement> {
        match self {
            Self::Runtime(row) => Some(row),
            Self::Waits(_) => None,
        }
    }
    pub fn wait(&self) -> Option<&WaitMeasurement> {
        match self {
            Self::Waits(row) => Some(row),
            Self::Runtime(_) => None,
        }
    }
    fn record(&self) -> TelemetryRecord {
        match self {
            Self::Runtime(row) => TelemetryRecord::QueryRuntime(row.as_ref().clone()),
            Self::Waits(row) => TelemetryRecord::QueryWaits(row.as_ref().clone()),
        }
    }
    fn from_record(record: TelemetryRecord) -> Result<Self> {
        match record {
            TelemetryRecord::QueryRuntime(row) => Ok(Self::Runtime(Box::new(row))),
            TelemetryRecord::QueryWaits(row) => Ok(Self::Waits(Box::new(row))),
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct CapturedQueryHistoryRow {
    pub reference: CapturedRecordReference,
    pub fragment: QueryHistoryFragment,
}

/// An archive/local owner authenticates immutable source, original membership and acquisition metadata first.
/// Structural replay binds those unchanged bytes; it grants no native read, current ownership or causal proof.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct CapturedQueryHistoryRead {
    pub description: CollectionDescription,
    pub read: CapturedReadRef,
    pub reference_coverage: ReferenceCoverage,
    pub collected_from: String,
    pub collected_until: String,
    pub rows: Vec<CapturedQueryHistoryRow>,
    pub read_complete: bool,
}
impl CapturedQueryHistoryRead {
    pub fn from_exports(
        description: CollectionDescription,
        read: CapturedReadRef,
        reference_coverage: ReferenceCoverage,
        collected_bounds: (String, String),
        rows: impl IntoIterator<Item = (ExportedRecord, u32)>,
        read_complete: bool,
    ) -> Result<Self> {
        let binding = read.bind(&description)?;
        let rows = rows
            .into_iter()
            .map(|(row, ordinal)| {
                let reference = binding.reference(&row, ordinal)?;
                Ok(CapturedQueryHistoryRow { reference, fragment: QueryHistoryFragment::from_record(row.record)? })
            })
            .collect::<Result<Vec<_>>>()?;
        let value = Self {
            description,
            read,
            reference_coverage,
            collected_from: collected_bounds.0,
            collected_until: collected_bounds.1,
            rows,
            read_complete,
        };
        value
            .is_valid()
            .then_some(value)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn stream(&self) -> Option<TelemetryStream> {
        match self.read.streams.as_slice() {
            [selected] if matches!(selected.stream, TelemetryStream::QueryRuntime | TelemetryStream::QueryWaits) => {
                Some(selected.stream)
            }
            _ => None,
        }
    }
    pub fn is_valid(&self) -> bool {
        self.stream().is_some_and(|stream| self.validate_stream(stream).is_ok())
    }

    pub(crate) fn validate_stream(&self, stream: TelemetryStream) -> Result<u32> {
        if ObservationBounds::new(&self.collected_from, &self.collected_until).is_none() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.read.validate_history(
            &self.description,
            stream,
            &self.reference_coverage,
            self.read_complete,
            &self.rows,
            |row| (&row.reference, row.fragment.record()),
        )
    }
}

impl CapturedReadRef {
    /// Check every original position even when a report displays only the beginning of a read.
    pub(crate) fn validate_history<'a, Row>(
        &self,
        source: &CollectionDescription,
        stream: TelemetryStream,
        coverage: &ReferenceCoverage,
        read_complete: bool,
        rows: &'a [Row],
        original: impl Fn(&'a Row) -> (&'a CapturedRecordReference, TelemetryRecord),
    ) -> Result<u32> {
        let selected = self
            .captured_rows(stream)
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        if self.streams.len() != 1
            || !matches!(stream, TelemetryStream::QueryRuntime | TelemetryStream::QueryWaits)
            || !matches!(source.target, CollectionTarget::Database(_))
            || source.partition != SourcePartition::Target
            || source.query_history().is_none_or(|history| !history.is_valid())
            || !coverage.is_valid()
            || rows.len() > MAX_CAPTURED_QUERY_HISTORY_ROWS
            || rows.len() > selected as usize
            || read_complete && rows.len() != selected as usize
        {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let receipt = self.bind(source)?;
        let mut positions = BTreeSet::new();
        for row in rows {
            let (reference, record) = original(row);
            if record.stream() != stream
                || !positions.insert(reference.row_ordinal())
                || reference.is_informational() && coverage.complete
            {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            receipt.validate_canonical_record(reference, &record)?;
        }
        Ok(selected)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum RecordedQueryHistoryRead {
    Captured { read: Box<CapturedQueryHistoryRead> },
    Unavailable { reason: culprit_model::i18n::Message },
}
