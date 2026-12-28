//! Hand the saved catalogs to their engine, and keep where each object comes from.

use super::{CatalogContext, ObjectDefinitionFact, ObjectDefinitionRecord, Result, SnapshotDataset, TelemetryRecord};
use crate::{
    IndexStat, Observation, ObservationBody, TableStat,
    evidence::{EvidenceCapture, NativeProjection},
    retained_synthesis::collected_evidence::{
        invalid,
        own::{Host, SharedCaptures},
    },
    telemetry::{CollectionDescription, ExportedRecord, check_read},
};
use culprit_evidence::original_projection::{
    admit_records_in,
    catalog::{
        CatalogRow,
        history::{CatalogComparison, CatalogHistory},
        rows::CatalogRows,
        selection::{CatalogSelection, SelectedCatalog},
    },
    settings::projection::{self as settings, SettingUse},
    validate_native_records,
};
use culprit_model::{
    Engine, EngineId, GenericSection, Roster, derived_diagnosis::DerivedContextIssue as Issue,
    engine_access::EngineAccess, finding::CatalogObjectRef, locate_error,
};
use culprit_protocol::{
    StatementCounterSample,
    saved_catalog::{CatalogRead, CatalogSources, CatalogUse, ChangedInBetween, SavedCatalog, SavedCatalogRow},
    saved_scan::SavedScans,
    synthesis_catalog::{CatalogPolicy, CatalogRole, SavedObject, coverage::CatalogCoverage},
};

/// An engine's answers about its saved catalogs, without the types of its tables and indexes.
pub trait CatalogRules {
    /// Which captures belong together. The collector asks before it reads them, and the analysis once more.
    fn catalog_policy(&self) -> CatalogPolicy;
    fn compare_catalog<'a>(
        &self,
        history: CatalogHistory<'a, TelemetryRecord>,
        owner: &EngineId,
        issues: &mut Vec<Issue>,
    ) -> Result<Option<CatalogComparison<'a, TelemetryRecord>>>;
    fn read_catalogs(
        &self,
        selection: CatalogSelection<'_, TelemetryRecord>,
        owner: &EngineId,
    ) -> Result<CatalogContext>;
    /// The objects in these captures for whoever only looks at them, one capture for each kind. Their order is the
    /// caller's: an index names columns by their numbers, so it comes after them.
    fn shown_catalog(&self, captures: &[&EvidenceCapture]) -> ShownCatalog;
    /// `None` if the reports have another place for this capture.
    fn catalog_section(
        &self,
        source: &CollectionDescription,
        records: &[&TelemetryRecord],
        complete: bool,
    ) -> Result<Option<GenericSection>>;
}

#[derive(Default)]
pub struct ShownCatalog {
    pub rows: CatalogRows<TableStat, IndexStat>,
    /// The positions of the captures that the engine can't read.
    pub unread: Vec<usize>,
    /// How many of the indexes have a column whose name isn't in these captures.
    pub indexes_without_names: usize,
}

/// What only one engine can do with the selected captures.
trait ReadsCatalogs {
    fn read(&mut self, context: &mut CatalogContext, selected: &SelectedCatalog<'_, TelemetryRecord>) -> Result<()>;
    /// `whole` says that no row was left out.
    fn finish(self, context: &mut CatalogContext, whole: bool);
}

impl CatalogContext {
    fn of(
        selection: CatalogSelection<'_, TelemetryRecord>,
        owner: &EngineId,
        mut engine: impl ReadsCatalogs,
    ) -> Result<Self> {
        let primary = selection.primary();
        let role = selection.role();
        let selected = selection.into_parts();
        let mut context = Self {
            primary: Some((primary.original().clone(), primary.source().target.clone())),
            coverage: CatalogCoverage::with_issues(selected.issues),
            ..Default::default()
        };
        for original in &selected.incomplete {
            let native = original.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
            context.coverage.record_incomplete(native, original.is_read_complete())?;
        }
        for selected in &selected.originals {
            if selected.original.source().observation.snapshot_dataset() == Some(SnapshotDataset::Settings) {
                context.read_settings(selected.input, selected.original, owner)?;
            } else {
                context.provenance.bind(selected)?;
                engine.read(&mut context, selected)?;
            }
        }
        engine.finish(&mut context, selected.originals.iter().all(SelectedCatalog::is_whole));
        if matches!(role, CatalogRole::Companion) && !context.inputs().is_empty() {
            context.coverage.issue(Issue::AcquisitionCatalogOnly);
        }
        Ok(context)
    }

    fn read_settings(&mut self, input: u16, original: &NativeProjection<'_>, owner: &EngineId) -> Result<()> {
        let native = original.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let mut projected = true;
        for row in original.records() {
            let TelemetryRecord::Setting(setting) = &row.row().record else {
                projected = false;
                continue;
            };
            match settings::project(original.source(), setting, owner, SettingUse::Advice) {
                Ok(Some(setting)) => self.rows.settings.push(setting),
                Ok(None) => {}
                Err(issue) => {
                    self.coverage.issue(issue);
                    projected = false;
                }
            }
        }
        self.coverage.record_native(native, input, projected)
    }
}

impl CatalogRow for TelemetryRecord {
    fn saved_object(&self) -> Option<SavedObject<'_>> {
        let (identity, properties) = match self {
            Self::Operational(row) => match &row.body {
                ObservationBody::CounterSet(set) => (&set.identity, &set.properties),
                ObservationBody::CatalogCounters(point) => (&point.catalog.identity, &point.catalog.properties),
                ObservationBody::StatementCounters(sample) => return Some(counted(sample)),
                ObservationBody::StatementCounterBlock(block) => return block.samples.first().map(counted),
                _ => return None,
            },
            Self::ObjectDefinition(ObjectDefinitionRecord {
                fact: ObjectDefinitionFact::NativeCatalog(row), ..
            }) => (&row.identity, &row.properties),
            _ => return None,
        };
        Some(SavedObject { id: &identity.id, qualifiers: &identity.qualifiers, properties: Some(properties) })
    }
}

/// Every statement in a block is of the database that the read was about.
fn counted(sample: &StatementCounterSample) -> SavedObject<'_> {
    SavedObject { id: &sample.identity.query_id, qualifiers: &sample.identity.qualifiers, properties: None }
}

impl<Own: SavedScans<CollectionDescription, Observation>> Host<Own> {
    fn catalog_read<'a>(
        &self,
        used: CatalogUse,
        source: &'a CollectionDescription,
        records: impl Iterator<Item = &'a TelemetryRecord>,
        complete: bool,
    ) -> Result<CatalogRead<'a, Own>> {
        let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let stream = snapshot.dataset.stream();
        let row = |record: &'a TelemetryRecord| {
            (record.stream() == stream).then_some(record).and_then(|record| self.catalog_row(record))
        };
        Ok(CatalogRead {
            target: &source.target,
            used,
            dataset: snapshot.dataset.try_map_native(self.dataset).ok_or_else(|| locate_error!(invalid()))?,
            observed_until: &snapshot.observed_until,
            sources: &snapshot.sources,
            rows: records.map(row).collect(),
            complete,
        })
    }

    /// Only a complete capture is ever selected.
    fn selected<'a>(&self, original: &'a NativeProjection<'a>) -> Result<CatalogRead<'a, Own>> {
        let records = original.records().iter().map(|row| &row.row().record);
        self.catalog_read(CatalogUse::Judged, original.source(), records, true)
    }

    fn kept<'a>(&self, selected: &SelectedCatalog<'a, TelemetryRecord>) -> Result<CatalogRead<'a, Own>> {
        let records = selected.original.records();
        let kept = selected.kept().map(|position| &records[position].row().record);
        self.catalog_read(CatalogUse::Judged, selected.original.source(), kept, selected.is_whole())
    }

    fn catalog_row<'a>(&self, record: &'a TelemetryRecord) -> Option<SavedCatalogRow<'a, Own>> {
        match record {
            TelemetryRecord::Operational(Observation { body, .. }) => match body {
                ObservationBody::CounterSet(point) => Some(SavedCatalogRow::Counters(point)),
                ObservationBody::CatalogCounters(point) => Some(SavedCatalogRow::Measured(point)),
                ObservationBody::Engine(fact) => (self.fact)(fact).map(SavedCatalogRow::Own),
                _ => None,
            },
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord { fact, .. }) => match fact {
                ObjectDefinitionFact::NativeCatalog(definition) => Some(SavedCatalogRow::Definition(definition)),
                ObjectDefinitionFact::Engine(fact) => (self.fact)(fact).map(SavedCatalogRow::Own),
                _ => None,
            },
            _ => None,
        }
    }
}

type Catalog<Own> = <Own as SavedScans<CollectionDescription, Observation>>::Catalog;
type Table<Own> = <Catalog<Own> as SavedCatalog<Own>>::Table;
type Index<Own> = <Catalog<Own> as SavedCatalog<Own>>::Index;

struct Reading<'h, Own: SavedScans<CollectionDescription, Observation>> {
    host: &'h Host<Own>,
    left: <Catalog<Own> as SavedCatalog<Own>>::Reading,
}

impl<Own> ReadsCatalogs for Reading<'_, Own>
where
    Own: SavedScans<CollectionDescription, Observation>,
    TableStat: From<Table<Own>>,
    IndexStat: From<Index<Own>>,
    for<'a> CatalogObjectRef: From<&'a Table<Own>> + From<&'a Index<Own>>,
{
    fn read(&mut self, context: &mut CatalogContext, selected: &SelectedCatalog<'_, TelemetryRecord>) -> Result<()> {
        let (input, source) = (selected.input, selected.original.source());
        check_read(source)?;
        let native = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let Some(projected) = Catalog::<Own>::project(&mut self.left, &self.host.kept(selected)?)? else {
            context.coverage.issue(Issue::PartialCatalog);
            return Ok(());
        };
        match Catalog::<Own>::SOURCES {
            CatalogSources::AsRead => {
                let complete = context.provenance.append(input, projected, &mut context.rows)?;
                context.coverage.record_native(native, input, complete)?;
            }
            CatalogSources::Shared => {
                let empty = projected.rows.is_empty() && selected.is_whole();
                context.coverage.record_declared(native.dataset, input, projected.complete, empty);
                context.provenance.append(input, projected, &mut context.rows)?;
            }
        }
        if !selected.is_whole() && selected.kept().next().is_none() {
            context.coverage.record_all_changed(native, selected.original.records().len());
        }
        Ok(())
    }

    fn finish(self, context: &mut CatalogContext, whole: bool) {
        let all_trusted = whole && context.rows.constraints.is_empty();
        let options = Catalog::<Own>::finish(self.left, &mut context.coverage, all_trusted);
        for option in options {
            let table = option.and_then(|(at, option)| Some((context.rows.tables.get_mut(at)?, option)));
            if let Some((table, option)) = table {
                table.storage.get_or_insert_with(Default::default).options.push(option);
            } else {
                context.coverage.issue(Issue::PartialCatalog);
            }
        }
    }
}

impl<Own> CatalogRules for Host<Own>
where
    Own: SavedScans<CollectionDescription, Observation>,
    TableStat: From<Table<Own>>,
    IndexStat: From<Index<Own>>,
    for<'a> CatalogObjectRef: From<&'a Table<Own>> + From<&'a Index<Own>>,
{
    fn catalog_policy(&self) -> CatalogPolicy {
        Catalog::<Own>::POLICY
    }

    fn compare_catalog<'a>(
        &self,
        history: CatalogHistory<'a, TelemetryRecord>,
        owner: &EngineId,
        issues: &mut Vec<Issue>,
    ) -> Result<Option<CatalogComparison<'a, TelemetryRecord>>> {
        let Some(compare) = Catalog::<Own>::HISTORY else { return Ok(None) };
        history.compare(owner, issues, |family, previous, current| {
            Ok(compare(family, &self.selected(previous)?, &self.selected(current)?))
        })
    }

    fn read_catalogs(
        &self,
        mut selection: CatalogSelection<'_, TelemetryRecord>,
        owner: &EngineId,
    ) -> Result<CatalogContext> {
        selection.require_complete_partitions(|original| {
            self.selected(original).is_ok_and(|partitions| Catalog::<Own>::has_every_partition(&partitions))
        });
        let (inputs, catalogs): (Vec<_>, Vec<_>) = selection
            .originals()
            .iter()
            .filter(|(_, original)| original.source().observation.snapshot_dataset() != Some(SnapshotDataset::Settings))
            .map(|&(input, original)| Ok((input, self.selected(original)?)))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        match Catalog::<Own>::changed_in_between(&catalogs) {
            ChangedInBetween::Nothing => {}
            ChangedInBetween::Rows(rows) => selection.leave_out_changed(inputs.into_iter().zip(rows)),
            ChangedInBetween::Database => selection.withhold_catalogs(),
        }
        CatalogContext::of(selection, owner, Reading { host: self, left: Default::default() })
    }

    fn shown_catalog(&self, captures: &[&EvidenceCapture]) -> ShownCatalog {
        let (mut left, mut shown) = (Default::default(), ShownCatalog::default());
        for (at, capture) in captures.iter().enumerate() {
            let records = capture.records().iter().map(|row| &row.row().record);
            let read = self.catalog_read(CatalogUse::Shown, capture.source(), records, capture.is_read_complete());
            match read.and_then(|read| Catalog::<Own>::project(&mut left, &read)) {
                Ok(None) => {}
                Ok(Some(projected)) => {
                    shown.indexes_without_names += projected.indexes_without_names();
                    shown.rows.show(projected);
                }
                Err(_) => shown.unread.push(at),
            }
        }
        shown
    }

    fn catalog_section(
        &self,
        source: &CollectionDescription,
        records: &[&TelemetryRecord],
        complete: bool,
    ) -> Result<Option<GenericSection>> {
        Catalog::<Own>::section(&self.catalog_read(CatalogUse::Shown, source, records.iter().copied(), complete)?)
    }
}

/// Culprit has no code for this engine, so it can only say that a catalog is there.
struct Unread;

impl ReadsCatalogs for Unread {
    fn read(&mut self, context: &mut CatalogContext, _: &SelectedCatalog<'_, TelemetryRecord>) -> Result<()> {
        context.coverage.issue(Issue::PartialCatalog);
        Ok(())
    }

    fn finish(self, _: &mut CatalogContext, _: bool) {}
}

impl CatalogRules for SharedCaptures {
    fn catalog_policy(&self) -> CatalogPolicy {
        CatalogPolicy::NOTHING_SAVED
    }

    fn compare_catalog<'a>(
        &self,
        _: CatalogHistory<'a, TelemetryRecord>,
        _: &EngineId,
        _: &mut Vec<Issue>,
    ) -> Result<Option<CatalogComparison<'a, TelemetryRecord>>> {
        Ok(None)
    }

    fn read_catalogs(
        &self,
        selection: CatalogSelection<'_, TelemetryRecord>,
        owner: &EngineId,
    ) -> Result<CatalogContext> {
        CatalogContext::of(selection, owner, Unread)
    }

    fn shown_catalog(&self, _: &[&EvidenceCapture]) -> ShownCatalog {
        ShownCatalog::default()
    }

    fn catalog_section(
        &self,
        _: &CollectionDescription,
        _: &[&TelemetryRecord],
        _: bool,
    ) -> Result<Option<GenericSection>> {
        Ok(None)
    }
}

/// One saved capture of the catalog as a table for a person. `None` if the reports have another place for it.
pub fn catalog_section_in<'a>(
    source: &CollectionDescription,
    records: impl IntoIterator<Item = &'a ExportedRecord>,
    complete: bool,
    roster: &Roster,
    owner: Engine,
) -> Result<Option<GenericSection>> {
    roster.admit_value(source)?;
    EngineAccess::admitted(owner).require_owner(source.target.engine())?;
    check_read(source)?;
    let records = records.into_iter().collect::<Vec<_>>();
    validate_native_records(source, records.iter().copied())?;
    admit_records_in(source, records.iter().copied(), roster)?;
    let rows = records.iter().map(|record| &record.record).collect::<Vec<_>>();
    super::super::captures_of(&owner.id()).catalog_section(source, &rows, complete)
}
