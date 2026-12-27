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
        state::{SnapshotEnvelope, delivered_sources},
    },
};
use culprit_model::{
    NativeQueryIdentity, Result, StateSourceCoverage, derived_diagnosis::CollectedAnalysisLimit, locate_error,
};
use culprit_protocol::{
    DatasetFields, DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, StatementCapture, StatementContribution,
    StatementCounterRead, StatementCounterRow, StatementQueryMetrics, TelemetryStream,
    derived_diagnosis::DefinedQuery,
    query_definitions::{DefinitionSource, NativeRetainedPlan, QueryDefinition},
};
use std::collections::HashSet;

/// Only the closed record owner can decode a snapshot of counters or a statement definition.
pub trait StatementRecord: RetainedRecord {
    fn statement_read<'a>(
        source: &'a Self::Source,
        records: &[OriginalProjectionRecord<'a, ExportedRecord<Self>>],
        read_complete: bool,
    ) -> Result<StatementCounterRead<'a>>;
    fn statement_definition(&self) -> Option<&QueryDefinition>;
    fn retained_plan(&self) -> Option<&NativeRetainedPlan>;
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
        let own = Companion::Definitions.select(self.original, &self.read.coverage().source, originals)?;
        let mut entries = own.map(definitions_of::<Row, D>).transpose()?.unwrap_or_default();
        // A capture of the server's own texts goes before what a session has shown.
        let recorded: HashSet<_> =
            entries.iter().filter(|entry| entry.definition.sql.is_available()).map(|entry| entry.key()).collect();
        let shown: Vec<_> = self.shown()?.into_iter().filter(|shown| !recorded.contains(&shown.key())).collect();
        let named: HashSet<_> = shown.iter().map(SelectedDefinition::key).collect();
        entries.retain(|entry| !named.contains(&entry.key()));
        entries.extend(shown);
        if let (None, []) = (own, entries.as_slice()) {
            return Ok(None);
        }
        let preceding = self.preceding::<D>(originals)?;
        Ok(Some(SelectedDefinitions { counters: self, entries, preceding }))
    }

    /// The plans that the same server had kept, from the read closest to this one. `view` is where it keeps them.
    pub fn kept_plans<D>(&self, view: &str, originals: &[Original<'a, Row>]) -> Result<Option<SelectedPlans<'a, Row>>>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        let kept = Companion::KeptPlans.select(self.original, view, originals)?;
        kept.map(SelectedPlans::open::<D>).transpose()
    }

    /// The SQL that came with the counters themselves.
    fn shown(&self) -> Result<Vec<SelectedDefinition<'a, Row>>> {
        let Some((record, shown)) = self.read.shown() else { return Ok(vec![]) };
        let mut entries = Vec::with_capacity(shown.definitions.len());
        for definition in &shown.definitions {
            if !definition.matches_source(self.original.source())? {
                return Err(locate_error!(invalid()));
            }
            entries.push(SelectedDefinition { definition, original: self.original, record });
        }
        Ok(entries)
    }
}

/// Every record of a capture of definitions is one.
fn definitions_of<'a, Row, D>(original: Original<'a, Row>) -> Result<Vec<SelectedDefinition<'a, Row>>>
where
    Row: StatementRecord,
    Row::Source: CatalogSource + DefinitionSource,
    D: EvidenceDomain<Row = Row, Source = Row::Source>,
{
    verified_range::<D>(original)?;
    if delivered_sources(original).is_none() {
        return Err(locate_error!(invalid()));
    }
    let entry = |(record, row): (usize, &'a OriginalProjectionRecord<'a, ExportedRecord<Row>>)| {
        let definition = row.row().record.statement_definition().ok_or_else(|| locate_error!(invalid()))?;
        if !definition.is_valid() || !definition.matches_source(original.source())? {
            return Err(locate_error!(invalid()));
        }
        Ok(SelectedDefinition { definition, original, record })
    };
    original.records().iter().enumerate().map(entry).collect()
}

/// A definition, and the record that has it.
struct SelectedDefinition<'a, Row: RetainedRecord> {
    definition: &'a QueryDefinition,
    original: Original<'a, Row>,
    record: usize,
}

impl<'a, Row: RetainedRecord> SelectedDefinition<'a, Row> {
    fn key(&self) -> &'a NativeQueryIdentity {
        &self.definition.identity
    }
}

/// A selected statement definition can only supply the SQL of the exact native entry it names.
pub struct SelectedDefinitions<'read, 'a, Row: RetainedRecord> {
    counters: &'read CounterRoster<'a, Row>,
    entries: Vec<SelectedDefinition<'a, Row>>,
    preceding: Option<CounterRoster<'a, Row>>,
}

impl<'a, Row: StatementRecord> SelectedDefinitions<'_, 'a, Row>
where
    Row::Source: CatalogSource + DefinitionSource,
{
    pub fn entries(&self) -> impl ExactSizeIterator<Item = &'a QueryDefinition> + '_ {
        self.entries.iter().map(|entry| entry.definition)
    }

    /// The capture before this one. Its native owner decides whether the two intervals meet.
    pub fn preceding(&self) -> Option<&CounterRoster<'a, Row>> {
        self.preceding.as_ref()
    }

    pub fn bind(&self, contributions: Vec<StatementContribution>) -> Result<StatementEvidence> {
        let mut evidence = StatementEvidence::default();
        for row in contributions {
            let SelectedDefinition { definition, original, record } =
                self.entries.get(row.definition).ok_or_else(|| locate_error!(invalid()))?;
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
                    reference: original.reference(*record)?,
                    sql: definition.sql.clone(),
                },
                self.counters.reference(row.counter, identity)?,
                preceding.transpose()?,
            )?;
        }
        Ok(evidence)
    }
}

/// Every record of a capture of kept plans is one.
pub struct SelectedPlans<'a, Row: RetainedRecord> {
    original: Original<'a, Row>,
    plans: Vec<&'a NativeRetainedPlan>,
    is_complete: bool,
}

impl<'a, Row: StatementRecord> SelectedPlans<'a, Row>
where
    Row::Source: CatalogSource + DefinitionSource,
{
    fn open<D>(original: Original<'a, Row>) -> Result<Self>
    where
        D: EvidenceDomain<Row = Row, Source = Row::Source>,
    {
        verified_range::<D>(original)?;
        let sources = delivered_sources(original).ok_or_else(|| locate_error!(invalid()))?;
        let is_complete = sources.iter().all(StateSourceCoverage::fully_observed);
        let plan = |row: &'a OriginalProjectionRecord<'a, ExportedRecord<Row>>| {
            let plan = row.row().record.retained_plan().filter(|plan| plan.is_valid());
            let plan = plan.ok_or_else(|| locate_error!(invalid()))?;
            plan.definition.require_source(original.source())?;
            Ok(plan)
        };
        let plans = original.records().iter().map(plan).collect::<Result<_>>()?;
        Ok(Self { original, plans, is_complete })
    }

    pub fn plans(&self) -> impl ExactSizeIterator<Item = &'a NativeRetainedPlan> + '_ {
        self.plans.iter().copied()
    }

    /// Whether these are all that the server had. Otherwise a newer one can be missing.
    pub fn is_complete(&self) -> bool {
        self.is_complete
    }

    pub fn reference(&self, position: usize) -> Result<DiagnosticEvidenceRef> {
        self.original.reference(position)
    }
}

#[cfg(test)]
mod original_tests {
    use super::*;
    use crate::original_projection::test_support::{Capture, Dataset, Domain};

    #[test]
    fn the_nearest_companion_must_be_the_requested_list_from_the_same_view() {
        let work = Capture::snapshot(Dataset::StatementCounters, 7);
        let texts = Capture::snapshot(Dataset::StatementDefinitions, 1).definitions(&["one"]);
        let plans = Capture::snapshot(Dataset::RetainedPlans, 4);
        let mut other = Capture::snapshot(Dataset::StatementDefinitions, 5);
        other.header().sources[0].source = "different-view".into();
        let work = work.original();
        let (texts, plans, other) = (texts.original(), plans.original(), other.original());
        let all = [&work, &texts, &plans, &other];
        let definitions = Companion::Definitions.select(&work, "statements", &all).unwrap().unwrap();
        assert_eq!(definitions.capture(), texts.capture());
        assert!(Companion::Definitions.select(&work, "absent", &all).unwrap().is_none());
    }

    #[test]
    fn a_reopened_definition_needs_a_complete_delivery_and_the_exact_native_query() {
        let saved = Capture::snapshot(Dataset::StatementDefinitions, 1).definitions(&["one"]);
        let mut original = saved.original();
        assert_eq!(definitions_of::<_, Domain>(&original).unwrap().len(), 1);
        original.rows.clear();
        assert!(definitions_of::<_, Domain>(&original).is_err());
        let mut different = saved;
        different.change_definition(|text| text.identity.query_id = "another".into());
        assert!(definitions_of::<_, Domain>(&different.original()).is_err());
    }
}
