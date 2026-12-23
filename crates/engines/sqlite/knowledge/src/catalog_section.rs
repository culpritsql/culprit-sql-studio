//! Present observed file catalog metadata without reading definition text.

use std::collections::BTreeMap;

use culprit_model::{
    Counter, DatabaseIdentity, GenericSection, LocalizedText, Result, SectionBody, SectionCell, SectionEntry,
    SectionHeader, SectionProvenance, SectionReason, SectionSource, SectionStatus, SectionValue, SensitiveKind,
    SourceState, StateSourceCoverage, UtcInstant, message, native_counters::NativeCounterSet,
};

use crate::{
    catalog::{ObjectKind, SequenceRow, Stat1Row},
    invalid, label,
    reads::{FileDataset, Read},
    retained_catalog::RecordedRow,
    selected::accepts_counter_set,
};

/// A stored file section can use catalog metadata or gauges. SQL bodies never enter this projection.
pub enum CatalogRecord<'a> {
    Object(RecordedRow<'a>),
    Measurements(&'a NativeCounterSet),
}

impl<'a> CatalogRecord<'a> {
    fn object(self, dataset: FileDataset) -> Result<SectionEntry> {
        let Self::Object(record) = self else { return Err(invalid()) };
        CatalogObject::from_record(dataset, record).map(object_entry)
    }

    fn measurements(self) -> Result<&'a NativeCounterSet> {
        let Self::Measurements(point) = self else { return Err(invalid()) };
        Ok(point)
    }
}

struct CatalogObject {
    name: String,
    kind: ObjectKind,
    table: String,
    table_kind: Option<String>,
    root_page: Option<Counter>,
}

impl CatalogObject {
    fn from_record(dataset: FileDataset, row: RecordedRow<'_>) -> Result<Self> {
        if !row.matches(dataset) {
            return Err(invalid());
        }
        let name = row.properties.get("name").filter(|name| label(name)).ok_or_else(invalid)?;
        let table = row.properties.get("table_name").filter(|name| label(name)).ok_or_else(invalid)?;
        if *name != row.identity.id {
            return Err(invalid());
        }
        let kind = match row.kind {
            "table" => ObjectKind::Table,
            "index" => ObjectKind::Index,
            "view" => ObjectKind::View,
            "trigger" => ObjectKind::Trigger,
            _ => return Err(invalid()),
        };
        let table_kind = row.properties.get("table_kind").cloned();
        if table_kind.as_deref().is_some_and(|kind| !matches!(kind, "table" | "virtual")) {
            return Err(invalid());
        }
        let root_page = row
            .properties
            .get("root_page")
            .map(|page| page.parse::<u64>().map(Counter::new).map_err(|_| invalid()))
            .transpose()?
            .filter(|page| page.get() != 0);
        Ok(Self { name: name.clone(), kind, table: table.clone(), table_kind, root_page })
    }
}

pub(crate) fn statistics(point: &NativeCounterSet) -> Result<Stat1Row> {
    if !accepts_counter_set(FileDataset::Statistics, point) {
        return Err(invalid());
    }
    let (table, index) = serde_json::from_str(&point.identity.id).map_err(|_| invalid())?;
    let mut positions = BTreeMap::new();
    for gauge in &point.counters {
        let position = gauge.key.strip_prefix("estimate-").and_then(|n| n.parse::<usize>().ok()).ok_or_else(invalid)?;
        let value = Counter::new(gauge.value.integer().ok_or_else(invalid)?);
        if positions.insert(position, value).is_some() {
            return Err(invalid());
        }
    }
    let estimates =
        (0..point.counters.len()).map(|i| positions.remove(&i).ok_or_else(invalid)).collect::<Result<_>>()?;
    let row = Stat1Row { table, index, estimates };
    row.is_valid().then_some(row).ok_or_else(invalid)
}

pub(crate) fn sequence(point: &NativeCounterSet) -> Result<SequenceRow> {
    let [gauge] = point.counters.as_slice() else { return Err(invalid()) };
    if !accepts_counter_set(FileDataset::Sequences, point) || !label(&point.identity.id) {
        return Err(invalid());
    }
    let last_rowid = Counter::new(gauge.value.integer().ok_or_else(invalid)?);
    Ok(SequenceRow { table: point.identity.id.clone(), last_rowid })
}

impl Read {
    pub fn catalog_section<'a, Native: PartialEq>(
        &self,
        database: &DatabaseIdentity,
        snapshot: Option<&culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<Native>>>,
        records: impl Iterator<Item = Option<CatalogRecord<'a>>>,
        read_complete: bool,
    ) -> Result<Option<GenericSection>> {
        let Some(section) = CatalogSection::read(self.dataset, records)? else { return Ok(None) };
        let snapshot = snapshot
            .filter(|snapshot| snapshot.dataset == self.dataset.recorded() && snapshot.is_valid())
            .ok_or_else(invalid)?;
        let [coverage] = snapshot.sources.as_slice() else { return Err(invalid()) };
        self.require_file(database, &coverage.source)?;
        section.finish(database, &snapshot.observed_until, coverage, read_complete).map(Some)
    }
}

struct CatalogSection {
    id: &'static str,
    title: LocalizedText,
    body: SectionBody,
}

impl CatalogSection {
    fn read<'a>(
        dataset: FileDataset,
        records: impl Iterator<Item = Option<CatalogRecord<'a>>>,
    ) -> Result<Option<Self>> {
        let mut body = SectionBody::default();
        let records = records.map(|record| record.ok_or_else(invalid));
        let (id, title) = match dataset {
            FileDataset::Objects | FileDataset::Triggers => {
                body.entries = records.map(|record| record?.object(dataset)).collect::<Result<_>>()?;
                if dataset == FileDataset::Objects {
                    ("file-catalog-objects", message!("provider.sqlite.catalog_section.objects"))
                } else {
                    ("file-catalog-triggers", message!("provider.sqlite.catalog_section.triggers"))
                }
            }
            FileDataset::Statistics => {
                body.summary = Some(LocalizedText::new(message!("provider.sqlite.catalog_section.statistics_scope")));
                body.entries = records
                    .map(|record| statistics(record?.measurements()?).map(statistics_entry))
                    .collect::<Result<_>>()?;
                ("file-catalog-statistics", message!("provider.sqlite.catalog_section.statistics"))
            }
            FileDataset::Sequences => {
                body.entries = records
                    .map(|record| sequence(record?.measurements()?).map(sequence_entry))
                    .collect::<Result<_>>()?;
                ("file-catalog-sequences", message!("provider.sqlite.catalog_section.sequences"))
            }
            _ => return Ok(None),
        };
        Ok(Some(Self { id, title: LocalizedText::new(title), body }))
    }

    fn finish(
        self,
        database: &DatabaseIdentity,
        observed_until: &str,
        coverage: &StateSourceCoverage,
        read_complete: bool,
    ) -> Result<GenericSection> {
        let count = self.body.entries.len();
        let outcome = culprit_model::coverage::read_outcome(coverage, count, read_complete)?;
        let status = match outcome.state {
            SourceState::Collected => SectionStatus::Collected,
            SourceState::Empty => SectionStatus::Empty,
            SourceState::Partial => SectionStatus::Partial,
            SourceState::Unavailable => SectionStatus::Unavailable,
            SourceState::NotApplicable => SectionStatus::NotApplicable,
        };
        let observed_rows = matches!(status, SectionStatus::Collected | SectionStatus::Empty | SectionStatus::Partial)
            .then_some(count as u32);
        let unavailable_reasons = outcome
            .reason
            .into_iter()
            .map(|message| SectionReason { source: outcome.source.clone(), message })
            .collect();
        let header = SectionHeader {
            id: self.id.into(),
            title: self.title,
            provenance: SectionProvenance {
                engine: database.engine.clone(),
                scan_id: None,
                database: Some(database.clone()),
                taken_at: UtcInstant::parse(observed_until)?,
            },
            status,
            sources: vec![SectionSource { source: outcome.source, state: Some(outcome.state) }],
            observed_rows,
            unavailable_reasons,
            limitations: vec![],
        };
        Ok(GenericSection { header, body: self.body })
    }
}

fn object_entry(row: CatalogObject) -> SectionEntry {
    let kind = match (row.kind, row.table_kind.as_deref()) {
        (ObjectKind::Table, Some("virtual")) => message!("provider.sqlite.catalog_section.virtual_table"),
        (ObjectKind::Table, _) => message!("provider.sqlite.catalog_section.table"),
        (ObjectKind::Index, _) => message!("provider.sqlite.catalog_section.index"),
        (ObjectKind::View, _) => message!("provider.sqlite.catalog_section.view"),
        (ObjectKind::Trigger, _) => message!("provider.sqlite.catalog_section.trigger"),
    };
    let mut values = Vec::new();
    if matches!(row.kind, ObjectKind::Index | ObjectKind::Trigger) {
        values.push(SectionValue::new(
            "relation",
            message!("provider.sqlite.catalog_section.relation"),
            object(row.table),
        ));
    }
    if let Some(page) = row.root_page {
        values.push(SectionValue::new(
            "root-page",
            message!("provider.sqlite.catalog_section.root_page"),
            SectionCell::Code { code: page },
        ));
    }
    entry(row.name, LocalizedText::new(kind), values)
}

fn statistics_entry(row: Stat1Row) -> SectionEntry {
    let mut values = Vec::new();
    if let Some(index) = row.index {
        values.push(SectionValue::new("index", message!("provider.sqlite.catalog_section.index"), object(index)));
    }
    if let Some(first) = row.estimates.first() {
        values.push(SectionValue::new(
            "row-estimate",
            message!("provider.sqlite.catalog_section.row_estimate"),
            *first,
        ));
    }
    for (offset, estimate) in row.estimates.iter().skip(1).enumerate() {
        let prefix = offset + 1;
        values.push(SectionValue::new(
            format!("prefix-{prefix}"),
            message!("provider.sqlite.catalog_section.prefix_estimate", prefix = prefix),
            *estimate,
        ));
    }
    entry(row.table, LocalizedText::new(message!("provider.sqlite.catalog_section.planner_estimate")), values)
}

fn sequence_entry(row: SequenceRow) -> SectionEntry {
    let values =
        vec![SectionValue::new("last-rowid", message!("provider.sqlite.catalog_section.high_water"), row.last_rowid)];
    entry(row.table, LocalizedText::new(message!("provider.sqlite.catalog_section.sequence_scope")), values)
}

fn object(name: String) -> SectionCell {
    SectionCell::private(SensitiveKind::NativeIdentity, name)
}

fn entry(title: String, explanation: LocalizedText, values: Vec<SectionValue>) -> SectionEntry {
    SectionEntry {
        title: LocalizedText::engine(title),
        explanation,
        values,
        investigation: vec![],
        verification: vec![],
    }
}
