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
use culprit_model::{NativeQueryIdentity, Result, locate_error};
use culprit_protocol::{
    DatasetFields, DiagnosticEvidenceRef, ExportedRecord, NativeReadContext, RetainedRecord, StatementContribution,
    StatementCounterRead, StatementCounterRow, TelemetryStream,
    derived_diagnosis::DerivedQuery,
    query_definitions::{DefinitionSource, QueryDefinition},
};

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
        if read.points().len() != records.len() {
            return Err(locate_error!(invalid()));
        }
        let rows = records
            .iter()
            .zip(read.points())
            .enumerate()
            .map(|(position, (record, point))| StatementCounterRow {
                position,
                record_id: record.row().record_id.as_deref(),
                sample: point.sample(),
            })
            .collect();
        Ok(Self { original, read, rows })
    }

    pub fn read(&self) -> &StatementCounterRead<'a> {
        &self.read
    }

    pub fn rows(&self) -> &[StatementCounterRow<'a>] {
        &self.rows
    }

    pub fn qualified_acquisition(&self) -> Option<&'a NativeReadContext> {
        if !self.read.read_complete() || !self.read.coverage().complete_scope {
            return None;
        }
        let scope = self.original.source().catalog_scope()?;
        let ReadOwner::CatalogAcquisition(acquisition) = scope.owner? else { return None };
        Some(acquisition)
    }

    pub fn reference(&self, position: usize) -> Result<DiagnosticEvidenceRef> {
        self.original.reference(position)
    }

    pub fn entry_id(&self, identity: &NativeQueryIdentity) -> Result<String> {
        self.original.source().scoped_definition("collected-statement-entry-v1", identity)
    }

    pub fn preceding<D>(&self, originals: &[Original<'a, Row>]) -> Result<Option<Self>>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        Companion::PrecedingCounters.select(self.original, originals)?.map(Self::open::<D>).transpose()
    }

    pub fn definitions<D>(&self, originals: &[Original<'a, Row>]) -> Result<Option<SelectedDefinitions<'_, 'a, Row>>>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        let Some(original) = Companion::Definitions.select(self.original, originals)? else { return Ok(None) };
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
        Ok(Some(SelectedDefinitions { counters: self, original, entries }))
    }
}

/// A selected statement definition can only supply the SQL of the exact native entry it names.
pub struct SelectedDefinitions<'read, 'a, Row: RetainedRecord> {
    counters: &'read CounterRoster<'a, Row>,
    original: Original<'a, Row>,
    entries: Vec<&'a QueryDefinition>,
}

impl<'a, Row: StatementRecord> SelectedDefinitions<'_, 'a, Row>
where
    Row::Source: CatalogSource + DefinitionSource,
{
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &'a QueryDefinition> + '_ {
        self.entries.iter().copied()
    }

    pub fn bind(&self, contributions: Vec<StatementContribution>) -> Result<StatementEvidence> {
        let mut evidence = StatementEvidence::default();
        for row in contributions {
            let definition = self.entries.get(row.definition).ok_or_else(|| locate_error!(invalid()))?;
            let counter = self.counters.rows.get(row.counter).ok_or_else(|| locate_error!(invalid()))?;
            if definition.identity != counter.sample.identity
                || row.id != self.counters.entry_id(&definition.identity)?
                || row.baseline.is_some() && row.earlier.is_none()
            {
                return Err(locate_error!(invalid()));
            }
            evidence.record(
                row.id,
                DerivedQuery {
                    identity: definition.identity.clone(),
                    reference: self.original.reference(row.definition)?,
                    sql: definition.sql.clone(),
                },
                self.counters.reference(row.counter)?,
                row.earlier,
                row.baseline,
            )?;
        }
        Ok(evidence)
    }
}
