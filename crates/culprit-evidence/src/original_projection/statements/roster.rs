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
    DatasetFields, DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, StatementCapture, StatementContribution,
    StatementCounterRead, StatementCounterRow, StatementQueryMetrics, TelemetryStream,
    derived_diagnosis::DefinedQuery,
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
                    earlier: point.earlier(),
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

    /// Keep unavailable native measurements explicit even without definition evidence.
    /// Coverage and first-observed limitation order come from this same original.
    pub fn counter_only_limits(&self) -> Result<Vec<CollectedAnalysisLimit>> {
        self.read.validate_measurements()?;
        let complete = self.read.covers_all_work();
        StatementQueryMetrics::counter_only_limits(self.rows.iter().map(|row| row.sample), complete)
    }

    /// `None` if the read has a gap or no proven owner. Nobody may compare its totals then.
    pub fn capture(&self) -> Option<StatementCapture<'_>> {
        if !self.read.covers_all_work() {
            return None;
        }
        let scope = self.original.source().catalog_scope()?;
        let ReadOwner::CatalogAcquisition(context) = scope.owner? else { return None };
        let source = &self.read.coverage().source;
        Some(StatementCapture { source, context, rows: &self.rows, all: self.read.population() })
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
        originals: &[Original<'a, Row>],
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
        let preceding = self.preceding::<D>(originals)?;
        Ok(Some(SelectedDefinitions { counters: self, original, entries, preceding }))
    }
}

/// A selected statement definition can only supply the SQL of the exact native entry it names.
pub struct SelectedDefinitions<'read, 'a, Row: RetainedRecord> {
    counters: &'read CounterRoster<'a, Row>,
    original: Original<'a, Row>,
    entries: Vec<&'a QueryDefinition>,
    preceding: Option<CounterRoster<'a, Row>>,
}

impl<'a, Row: StatementRecord> SelectedDefinitions<'_, 'a, Row>
where
    Row::Source: CatalogSource + DefinitionSource,
{
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &'a QueryDefinition> + '_ {
        self.entries.iter().copied()
    }

    /// The capture before this one. Its native owner decides whether the two intervals meet.
    pub fn preceding(&self) -> Option<&CounterRoster<'a, Row>> {
        self.preceding.as_ref()
    }

    pub fn bind(&self, contributions: Vec<StatementContribution>) -> Result<StatementEvidence> {
        let mut evidence = StatementEvidence::default();
        for row in contributions {
            let definition = self.entries.get(row.definition).ok_or_else(|| locate_error!(invalid()))?;
            let identity = &definition.identity;
            if row.id != self.counters.entry_id(identity)? {
                return Err(locate_error!(invalid()));
            }
            let preceding = row.preceding.map(|position| {
                self.preceding().ok_or_else(|| locate_error!(invalid()))?.reference(position, identity)
            });
            evidence.record(
                row.id,
                DefinedQuery {
                    identity: definition.identity.clone(),
                    reference: self.original.reference(row.definition)?,
                    sql: definition.sql.clone(),
                },
                self.counters.reference(row.counter, identity)?,
                preceding.transpose()?,
            )?;
        }
        Ok(evidence)
    }
}
