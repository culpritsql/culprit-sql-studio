//! Reopen statement inputs once. Original positions survive SQL filtering and native ranking.
use super::{Companion, Original};
use crate::{
    analytical::evidence::EvidenceDomain,
    original_projection::{
        OriginalProjectionRecord,
        catalog::{CatalogSource, ReadOwner},
        finding::StatementEvidence,
        invalid,
        references::verified_range,
        state::{SnapshotEnvelope, complete_catalog},
    },
};
use culprit_model::{NativeQueryIdentity, Result, derived_diagnosis::CollectedAnalysisLimit, locate_error};
use culprit_protocol::{
    DatasetFields, DiagnosticEvidenceRef, ExportedRecord, NativeReadContext, RetainedRecord, StatementContribution,
    StatementCounterRead, StatementCounterRow, StatementQueryMetrics, TelemetryStream,
    derived_diagnosis::DerivedQuery,
    query_definitions::{DefinitionSource, QueryDefinition},
};

use std::sync::OnceLock;

/// Only the closed record owner can decode a snapshot of counters or a statement definition.
pub trait StatementRecord: RetainedRecord {
    fn statement_read<'a>(
        source: &'a Self::Source,
        records: &[OriginalProjectionRecord<'a, ExportedRecord<Self>>],
        read_complete: bool,
    ) -> Result<StatementCounterRead<'a>>;
    fn statement_definition(&self) -> Option<&QueryDefinition>;
}

pub struct CounterRoster<'a, Row: RetainedRecord> {
    original: Original<'a, Row>,
    read: StatementCounterRead<'a>,
    rows: Vec<StatementCounterRow<'a>>,
}

impl<'a, Row: StatementRecord> CounterRoster<'a, Row>
where
    Row::Source: CatalogSource + DefinitionSource,
{
    pub fn open<D>(original: Original<'a, Row>) -> Result<Self>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        let header = original.source().snapshot().ok_or_else(|| locate_error!(invalid()))?;
        if header.dataset != DatasetFields::StatementCounters
            || !header.is_valid()
            || original.captured_rows(TelemetryStream::OperationalSamples) != Some(header.records)
        {
            return Err(locate_error!(invalid()));
        }
        verified_range::<D>(original)?;
        let records = original.records();
        let read = Row::statement_read(original.source(), records, original.is_read_complete())?;
        let record = |point: usize| read.record(point).and_then(|at| records.get(at));
        let mut rows = read
            .points()
            .iter()
            .enumerate()
            .map(|(position, point)| {
                let record = record(position).ok_or_else(|| locate_error!(invalid()))?;
                Ok(StatementCounterRow {
                    position,
                    record_id: record.row().record_id.as_deref(),
                    sample: point.sample(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // Native aggregation and coverage follow the captured sequence. Each contribution
        // still identifies its exact position in the delivered records and admitted read.
        rows.sort_by_key(|row| record(row.position).map(|record| record.row_ordinal()));
        Ok(Self { original, read, rows })
    }

    pub fn read(&self) -> &StatementCounterRead<'a> {
        &self.read
    }

    pub fn rows(&self) -> &[StatementCounterRow<'a>] {
        &self.rows
    }

    /// Keep unavailable native measurements explicit even without definition evidence.
    /// Coverage and first-observed limitation order come from this same original.
    pub fn counter_only_limits(&self) -> Result<Vec<CollectedAnalysisLimit>> {
        self.read.validate_measurements()?;
        let complete = self.read.read_complete() && self.read.coverage().complete_scope;
        StatementQueryMetrics::counter_only_limits(self.rows.iter().map(|row| row.sample), complete)
    }

    pub fn qualified_acquisition(&self) -> Option<&'a NativeReadContext> {
        if !self.read.read_complete() || !self.read.coverage().complete_scope {
            return None;
        }
        let scope = self.original.source().catalog_scope()?;
        let ReadOwner::CatalogAcquisition(acquisition) = scope.owner? else { return None };
        Some(acquisition)
    }

    fn reference(&self, position: usize, identity: &NativeQueryIdentity) -> Result<DiagnosticEvidenceRef> {
        let point = self.read.points().get(position).ok_or_else(|| locate_error!(invalid()))?;
        if &point.sample().identity != identity {
            return Err(locate_error!(invalid()));
        }
        self.original.reference(self.read.record(position).ok_or_else(|| locate_error!(invalid()))?)
    }

    pub fn entry_id(&self, identity: &NativeQueryIdentity) -> Result<String> {
        self.original.source().scoped_definition("collected-statement-entry-v1", identity)
    }

    fn preceding<D>(&self, originals: &[Original<'a, Row>]) -> Result<Option<Self>>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        Companion::PrecedingCounters
            .select(self.original, &self.read.coverage().source, originals)?
            .map(Self::open::<D>)
            .transpose()
    }

    pub fn definitions<'read, D>(
        &'read self,
        originals: &'read [Original<'a, Row>],
    ) -> Result<Option<SelectedDefinitions<'read, 'a, Row>>>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        let Some(original) = Companion::Definitions.select(self.original, &self.read.coverage().source, originals)?
        else {
            return Ok(None);
        };
        verified_range::<D>(original)?;
        if !complete_catalog(original) {
            return Err(locate_error!(invalid()));
        }
        let mut entries = Vec::with_capacity(original.records().len());
        for record in original.records() {
            let definition = record.row().record.statement_definition().ok_or_else(|| locate_error!(invalid()))?;
            if !definition.is_valid() || !definition.matches_source(original.source())? {
                return Err(locate_error!(invalid()));
            }
            entries.push(definition);
        }
        let earlier = self.preceding::<D>(originals)?;
        Ok(Some(SelectedDefinitions {
            counters: self,
            original,
            entries,
            earlier,
            baseline: OnceLock::new(),
            originals,
        }))
    }
}

/// A selected statement definition can only supply the SQL of the exact native entry it names.
pub struct SelectedDefinitions<'read, 'a, Row: RetainedRecord> {
    counters: &'read CounterRoster<'a, Row>,
    original: Original<'a, Row>,
    entries: Vec<&'a QueryDefinition>,
    originals: &'read [Original<'a, Row>],
    earlier: Option<CounterRoster<'a, Row>>,
    baseline: OnceLock<Option<CounterRoster<'a, Row>>>,
}

impl<'a, Row: StatementRecord> SelectedDefinitions<'_, 'a, Row>
where
    Row::Source: CatalogSource + DefinitionSource,
{
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &'a QueryDefinition> + '_ {
        self.entries.iter().copied()
    }

    pub fn earlier(&self) -> Option<&CounterRoster<'a, Row>> {
        self.earlier.as_ref()
    }

    /// The native owner decides whether the first interval permits a baseline.
    /// Older captures need not be opened for long or invalid first intervals.
    pub fn open_baseline<D>(&self) -> Result<Option<&CounterRoster<'a, Row>>>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        if let Some(selected) = self.baseline.get() {
            return Ok(selected.as_ref());
        }
        let Some(earlier) = &self.earlier else { return Ok(None) };
        let selected = earlier.preceding::<D>(self.originals)?;
        Ok(self.baseline.get_or_init(|| selected).as_ref())
    }

    pub fn bind(&self, contributions: Vec<StatementContribution>) -> Result<StatementEvidence> {
        let mut evidence = StatementEvidence::default();
        for row in contributions {
            let definition = self.entries.get(row.definition).ok_or_else(|| locate_error!(invalid()))?;
            let identity = &definition.identity;
            if row.id != self.counters.entry_id(identity)? || row.baseline.is_some() && row.earlier.is_none() {
                return Err(locate_error!(invalid()));
            }
            let historical = |source: Option<&CounterRoster<'a, Row>>, position: Option<usize>| {
                position
                    .map(|position| source.ok_or_else(|| locate_error!(invalid()))?.reference(position, identity))
                    .transpose()
            };
            evidence.record(
                row.id,
                DerivedQuery {
                    identity: definition.identity.clone(),
                    reference: self.original.reference(row.definition)?,
                    sql: definition.sql.clone(),
                },
                self.counters.reference(row.counter, identity)?,
                historical(self.earlier(), row.earlier)?,
                historical(self.baseline.get().and_then(Option::as_ref), row.baseline)?,
            )?;
        }
        Ok(evidence)
    }
}
