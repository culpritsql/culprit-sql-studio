//! The selected file read owns its native row meaning. Core only binds these values into its envelopes.
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use std::collections::BTreeMap;

use culprit_model::{
    Counter, DatabaseIdentity, MeasurementScope, NativeIdentity, Result, StateSourceCoverage, UtcInstant,
    catalog::{CatalogEvidence, CatalogExpression, NativeCatalogDefinition},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
};
use culprit_protocol::{
    CapturedRead, CapturedReadFields, CollectionBudget, CollectionDescriptionFields, CollectionStop, ObservationFrame,
    Sample, SourcePartition,
};

use crate::{
    catalog::{
        self, ColumnRow, ForeignKeyRow, IndexRow, SEQUENCES, SchemaRow, SequenceRow, Stat1Row, column_row, field,
        foreign_key_row, index_row, schema_row, value,
    },
    file::{CLOCK_SQL, FileHealth, FilePragma, JournalMode, PragmaRow, PragmaValue},
    invalid,
    reads::{self, DeclaredRead, FILE_SOURCE, FileDataset, FileScope, SEQUENCE_SOURCE, STAT_SOURCE},
    scan::{self, scalar},
    session::{NativeRow, Session},
};

pub struct SelectedHeader {
    pub database: DatabaseIdentity,
    pub read: &'static reads::Read,
    pub observed_from: UtcInstant,
}

pub struct Selection {
    pub header: SelectedHeader,
    pub until: UtcInstant,
    pub rows: Vec<SelectedRow>,
    pub scope: culprit_protocol::SnapshotScope,
}

pub enum SelectedRow {
    Setting(PragmaRow),
    Counters { source: &'static str, counters: Box<NativeCounterSet> },
    Catalog(CatalogEvidence),
}

fn gauge(name: &str, count: Counter, unit: CounterUnit, source: &str, field: &str) -> NativeCounterSample {
    NativeCounterSample::gauge(name, count.get(), unit, MeasurementScope::Database, source, field)
}

fn counter_set(identity: NativeIdentity, counters: Vec<NativeCounterSample>) -> NativeCounterSet {
    NativeCounterSet {
        identity,
        scope: MeasurementScope::Database,
        counters,
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        properties: BTreeMap::new(),
    }
}

fn catalog_counters(catalog: NativeCatalogDefinition) -> SelectedRow {
    SelectedRow::Catalog(catalog.measured(MeasurementScope::Database, vec![]))
}

pub const SETTINGS_NAMESPACE: &str = "main.file";
pub const SETTINGS_CONTEXT: &str = "file";

impl From<PragmaRow> for SettingObservation {
    fn from(row: PragmaRow) -> Self {
        Self {
            source: FILE_SOURCE.into(),
            namespace: SETTINGS_NAMESPACE.into(),
            name: row.pragma.name().into(),
            scope: MeasurementScope::Database,
            nature: if matches!(row.pragma, FilePragma::PageCount | FilePragma::FreelistCount) {
                SettingNature::Measurement
            } else {
                SettingNature::Configuration
            },
            value: Some(row.raw),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: Some(SETTINGS_CONTEXT.into()),
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }
    }
}

/// A file pragma supplies one raw value. A saved observation must match that exact shape,
/// including its native context and absence of separate effective or default values.
pub fn project_retained_setting(
    row: &SettingObservation,
    for_checks: bool,
) -> Result<Option<culprit_model::catalog::Setting>> {
    if !row.is_valid() {
        return Err(invalid());
    }
    let pragma = FilePragma::from_name(&row.name).ok_or_else(invalid)?;
    let raw = row.value.clone().ok_or_else(invalid)?;
    let original = SettingObservation::from(PragmaRow { pragma, raw });
    if *row != original {
        return Err(invalid());
    }
    let mut setting = pragma.setting(original.value.ok_or_else(invalid)?)?;
    if row.nature == SettingNature::Measurement {
        return if for_checks { Ok(None) } else { Err(invalid()) };
    }
    setting.scope = "database".into();
    Ok(Some(setting))
}

pub fn accepts_catalog_kind(dataset: FileDataset, object_type: &str) -> bool {
    match dataset {
        FileDataset::Tables => object_type == "table",
        FileDataset::Indexes => object_type == "index",
        FileDataset::Columns => object_type == "column",
        FileDataset::ForeignKeys => object_type == "foreign-key-column",
        FileDataset::Objects => matches!(object_type, "table" | "index" | "view" | "trigger"),
        FileDataset::Triggers => object_type == "trigger",
        _ => false,
    }
}

/// Only `Tables` and `Indexes` datasets carry `CatalogCounters` records, and their counter list is always empty.
pub fn accepts_catalog_counters(dataset: FileDataset, object_type: &str, counter_count: usize) -> bool {
    accepts_catalog_kind(dataset, object_type)
        && matches!(dataset, FileDataset::Tables | FileDataset::Indexes)
        && counter_count == 0
}

fn gauge_unit(dataset: FileDataset, identity: &str, name: &str, source: &str, field: &str) -> Option<CounterUnit> {
    match dataset {
        FileDataset::Operational if name == identity && name == field && source == FILE_SOURCE => {
            match FilePragma::from_name(name)? {
                FilePragma::PageSize => Some(CounterUnit::Bytes),
                FilePragma::PageCount | FilePragma::FreelistCount => Some(CounterUnit::Count),
                _ => None,
            }
        }
        FileDataset::Operational
            if identity == "wal-file" && name == "wal-file-bytes" && source == "wal-file" && field == "bytes" =>
        {
            Some(CounterUnit::Bytes)
        }
        FileDataset::Sequences if source == SEQUENCE_SOURCE && name == "last-rowid" && field == "seq" => {
            Some(CounterUnit::Count)
        }
        FileDataset::Statistics
            if source == STAT_SOURCE
                && field == "stat"
                && name
                    .strip_prefix("estimate-")
                    .and_then(|index| index.parse::<u8>().ok().filter(|n| *n < 128 && n.to_string() == index))
                    .is_some() =>
        {
            Some(CounterUnit::Count)
        }
        _ => None,
    }
}

/// Validate a retained SQLite counter-set observation against this dataset's gauge rules.
pub fn accepts_counter_set(dataset: FileDataset, point: &NativeCounterSet) -> bool {
    point.scope == MeasurementScope::Database
        && point.is_valid()
        && point.identity.qualifiers.is_empty()
        && point.ratios.is_empty()
        && point.ratio_gaps.is_empty()
        && point.properties.is_empty()
        && !point.counters.is_empty()
        && point.counters.iter().all(|counter| {
            counter.nature == CounterNature::Gauge
                && counter.value.integer().is_some()
                && gauge_unit(dataset, &point.identity.id, &counter.key, &counter.native_object, &counter.native_name)
                    == Some(counter.unit)
        })
}

/// A missing or malformed row carries no evidence of an empty WAL.
pub fn retained_wal(point: &NativeCounterSet) -> Option<crate::file::SqliteFileHealth> {
    let [gauge] = point.counters.as_slice() else { return None };
    if point.identity.id != "wal-file" || !accepts_counter_set(FileDataset::Operational, point) {
        return None;
    }
    Some(crate::file::SqliteFileHealth { wal_bytes: Some(gauge.value.integer()? as f64), before: None })
}

pub enum RetainedSqliteRecord<'a> {
    Setting(&'a SettingObservation),
    ObjectDefinition { source: &'a str, object_type: Option<&'a str> },
    CatalogCounters { source: &'a str, scope: MeasurementScope, object_type: &'a str, counter_count: usize },
    CounterSet { source: &'a str, scope: MeasurementScope, counters: &'a NativeCounterSet },
    Other,
}

pub fn validate_retained_record(
    dataset: FileDataset,
    expected_source: &str,
    record: RetainedSqliteRecord<'_>,
) -> Result<()> {
    let accepted = match record {
        RetainedSqliteRecord::Setting(row) => {
            dataset == FileDataset::Settings && project_retained_setting(row, true).is_ok()
        }
        RetainedSqliteRecord::ObjectDefinition { source, object_type } => {
            source == expected_source && object_type.is_some_and(|kind| accepts_catalog_kind(dataset, kind))
        }
        RetainedSqliteRecord::CatalogCounters { source, scope, object_type, counter_count } => {
            source == expected_source
                && scope == MeasurementScope::Database
                && accepts_catalog_counters(dataset, object_type, counter_count)
        }
        RetainedSqliteRecord::CounterSet { source, scope, counters } => {
            source == expected_source && scope == MeasurementScope::Database && accepts_counter_set(dataset, counters)
        }
        RetainedSqliteRecord::Other => false,
    };
    accepted.then_some(()).ok_or_else(invalid)
}

/// Extract at most one WAL health measurement for the matching SQLite file target.
pub fn extract_single_wal_health<'a>(
    snapshot_database: Option<&DatabaseIdentity>,
    read_database: Option<&DatabaseIdentity>,
    counter_sets: impl IntoIterator<Item = &'a NativeCounterSet>,
) -> Result<Option<crate::file::SqliteFileHealth>> {
    if snapshot_database != read_database {
        return Err(invalid());
    }
    let mut measurements = counter_sets.into_iter().filter_map(retained_wal);
    let health = measurements.next();
    if measurements.next().is_some() {
        return Err(invalid());
    }
    Ok(health)
}

/// Admission to a registered selected dataset. Scan-only declarations cannot be captured here.
pub struct SelectedRead {
    declaration: &'static reads::Read,
}

impl SelectedRead {
    pub fn new(dataset: FileDataset) -> Result<Self> {
        let declaration = reads::selected_read(dataset).ok_or_else(invalid)?;
        Ok(Self { declaration })
    }

    pub fn source(&self) -> &'static str {
        self.declaration.source
    }

    pub fn capture(
        &self,
        reader: &mut impl Session,
        database: &DatabaseIdentity,
        budget: &CollectionBudget,
        wal_bytes: impl FnOnce() -> Result<Counter>,
    ) -> Result<Selection> {
        budget.validate()?;
        let dataset = self.declaration.dataset;
        let from = UtcInstant::parse(&scalar(reader, CLOCK_SQL)?)?;
        let mut rows = Vec::new();
        let sampled = match dataset {
            FileDataset::Settings | FileDataset::Operational => settings(reader, wal_bytes, dataset, &mut rows)?,
            FileDataset::Statistics => ReadRows::Statistics(statistics(reader, &mut rows)?),
            FileDataset::Sequences => ReadRows::Sequences(sequences(reader, &mut rows)?),
            _ => schema(reader, self.declaration, budget, &mut rows)?,
        };
        let until = UtcInstant::parse(&scalar(reader, CLOCK_SQL)?)?;
        let applicable =
            sampled.validate(FileObservation { database, start: from.as_str(), until: until.as_str(), budget })?;
        let source = self.source();
        let scope = if applicable {
            culprit_protocol::SnapshotScope::complete(source)
        } else {
            culprit_protocol::SnapshotScope::NotApplicable { source: source.into() }
        };
        Ok(Selection {
            header: SelectedHeader { database: database.clone(), read: self.declaration, observed_from: from },
            until,
            rows,
            scope,
        })
    }
}

fn counter(source: &'static str, identity: NativeIdentity, gauges: Vec<NativeCounterSample>) -> SelectedRow {
    SelectedRow::Counters { source, counters: Box::new(counter_set(identity, gauges)) }
}

fn properties(row: &NativeRow, fields: &[(usize, &str)]) -> BTreeMap<String, String> {
    fields
        .iter()
        .filter_map(|(i, name)| row.get(*i).and_then(Clone::clone).map(|value| (name.to_string(), value)))
        .collect()
}

fn definition(
    kind: &str,
    id: &str,
    row: &NativeRow,
    fields: &[(usize, &str)],
    ddl: Option<&str>,
) -> NativeCatalogDefinition {
    NativeCatalogDefinition {
        identity: NativeIdentity::new(id).qualified("schema", "main"),
        object_type: kind.into(),
        properties: properties(row, fields),
        definition: ddl.map(CatalogExpression::version_only),
        predicate: None,
    }
}

enum ReadRows {
    Settings(Vec<PragmaRow>),
    Operational(FileHealth),
    Tables(Vec<SchemaRow>),
    Indexes(Vec<IndexRow>),
    Columns(Vec<ColumnRow>),
    ForeignKeys(Vec<ForeignKeyRow>),
    Objects(Vec<SchemaRow>),
    Triggers(Vec<SchemaRow>),
    Statistics(Option<Vec<Stat1Row>>),
    Sequences(Option<Vec<SequenceRow>>),
}

struct FileObservation<'a> {
    database: &'a DatabaseIdentity,
    start: &'a str,
    until: &'a str,
    budget: &'a CollectionBudget,
}

impl FileObservation<'_> {
    fn validate<E: DeclaredRead>(&self, rows: Option<Vec<E::Row>>) -> Result<()> {
        let source = E::READ.source_id()?;
        let observed_from = UtcInstant::parse(self.start)?;
        let observed_until = UtcInstant::parse(self.until)?;
        let (rows, coverage) = if let Some(rows) = rows {
            let count = u32::try_from(rows.len()).map_err(|_| CollectionStop::RowLimit.error())?;
            (rows, StateSourceCoverage::collected(E::READ.source.into(), count))
        } else {
            (Vec::new(), StateSourceCoverage::not_applicable(E::READ.source.into()))
        };
        let observed_at = observed_until.clone();
        let database = self.database.clone();
        let read: CapturedRead<E> = CapturedReadFields {
            description: CollectionDescriptionFields {
                source: source.clone(),
                target: database.clone().into(),
                scope: FileScope { database },
                partition: SourcePartition::Target,
                observation: ObservationFrame::Snapshot {
                    observed_from,
                    observed_until,
                    records: coverage.records,
                    sources: vec![coverage],
                },
                continuity: culprit_model::SourceContinuity::Unverified,
            },
            rows: rows
                .into_iter()
                .enumerate()
                .map(|(position, row)| Sample {
                    source: source.clone(),
                    key: position.to_string(),
                    observed_at: observed_at.clone(),
                    row,
                })
                .collect(),
            read_complete: true,
        };
        E::validate(&read, self.budget)
    }
}

impl ReadRows {
    fn validate(self, observation: FileObservation<'_>) -> Result<bool> {
        match self {
            Self::Settings(rows) => observation.validate::<reads::Settings>(Some(rows))?,
            Self::Operational(row) => observation.validate::<reads::Operational>(Some(vec![row]))?,
            Self::Tables(rows) => observation.validate::<reads::Tables>(Some(rows))?,
            Self::Indexes(rows) => observation.validate::<reads::Indexes>(Some(rows))?,
            Self::Columns(rows) => observation.validate::<reads::Columns>(Some(rows))?,
            Self::ForeignKeys(rows) => observation.validate::<reads::ForeignKeys>(Some(rows))?,
            Self::Objects(rows) => observation.validate::<reads::Objects>(Some(rows))?,
            Self::Triggers(rows) => observation.validate::<reads::Triggers>(Some(rows))?,
            Self::Statistics(rows) => {
                let applicable = rows.is_some();
                observation.validate::<reads::Statistics>(rows)?;
                return Ok(applicable);
            }
            Self::Sequences(rows) => {
                let applicable = rows.is_some();
                observation.validate::<reads::Sequences>(rows)?;
                return Ok(applicable);
            }
        }
        Ok(true)
    }
}

fn settings(
    reader: &mut impl Session,
    wal_bytes: impl FnOnce() -> Result<Counter>,
    dataset: FileDataset,
    out: &mut Vec<SelectedRow>,
) -> Result<ReadRows> {
    let rows = FilePragma::ALL
        .into_iter()
        .map(|pragma| Ok(PragmaRow { pragma, raw: scan::pragma(reader, pragma)? }))
        .collect::<Result<Vec<_>>>()?;
    if dataset == FileDataset::Settings {
        out.extend(rows.iter().cloned().map(SelectedRow::Setting));
        return Ok(ReadRows::Settings(rows));
    }

    let pragma_value = |key| rows.iter().find(|row| row.pragma == key).ok_or_else(invalid)?.value();
    let PragmaValue::JournalMode(journal_mode) = pragma_value(FilePragma::JournalMode)? else { return Err(invalid()) };
    let count = |key| match pragma_value(key)? {
        PragmaValue::Count(count) => Ok(count),
        _ => Err(invalid()),
    };
    let health = FileHealth {
        journal_mode,
        page_size: count(FilePragma::PageSize)?,
        pages: count(FilePragma::PageCount)?,
        free_pages: count(FilePragma::FreelistCount)?,
        wal_bytes: (journal_mode == JournalMode::Wal).then(wal_bytes).transpose()?,
    };
    for (pragma, count, unit) in [
        (FilePragma::PageSize, health.page_size, CounterUnit::Bytes),
        (FilePragma::PageCount, health.pages, CounterUnit::Count),
        (FilePragma::FreelistCount, health.free_pages, CounterUnit::Count),
    ] {
        let name = pragma.name();
        out.push(counter(FILE_SOURCE, NativeIdentity::new(name), vec![gauge(name, count, unit, FILE_SOURCE, name)]));
    }
    if let Some(bytes) = health.wal_bytes {
        out.push(counter(
            FILE_SOURCE,
            NativeIdentity::new("wal-file"),
            vec![gauge("wal-file-bytes", bytes, CounterUnit::Bytes, "wal-file", "bytes")],
        ));
    }
    Ok(ReadRows::Operational(health))
}
fn schema(
    reader: &mut impl Session,
    read: &reads::Read,
    budget: &CollectionBudget,
    out: &mut Vec<SelectedRow>,
) -> Result<ReadRows> {
    let dataset = read.dataset;
    let statements = read.statements();
    let statement = statements.first().ok_or_else(invalid)?;
    let objects = reader.query(statement, &[])?;
    let mut schema_rows = Vec::new();
    let mut index_rows = Vec::new();
    let mut column_rows = Vec::new();
    let mut foreign_keys = Vec::new();
    for row in &objects {
        let kind = value(row, 0)?;
        let name = value(row, 1)?;
        let table = kind == "table";
        let selected = match dataset {
            FileDataset::Tables => table,
            FileDataset::Indexes => false,
            FileDataset::Triggers => kind == "trigger",
            FileDataset::Objects => true,
            _ => false,
        };
        if selected {
            schema_rows.push(schema_row(row)?);
            // CHECK clauses stay in the hashed table definition; evaluating/deparsing SQL is never part of a poll.
            let mut catalog = definition(
                kind,
                name,
                row,
                &[(1, "name"), (3, "table_kind"), (4, "without_rowid"), (5, "table_name"), (6, "root_page")],
                row[2].as_deref(),
            );
            if dataset == FileDataset::Tables {
                match catalog::optional(row, 7)? {
                    Some(key @ ("0" | "1")) => {
                        catalog.properties.insert("has_primary_key".into(), key.into());
                    }
                    None if row[3].as_deref() == Some("virtual") => {}
                    _ => return Err(invalid()),
                }
            }
            out.push(if dataset == FileDataset::Tables {
                catalog_counters(catalog)
            } else {
                SelectedRow::Catalog(CatalogEvidence::Definition(Box::new(catalog)))
            });
        }
        if table && dataset == FileDataset::Indexes {
            for index in reader.query(catalog::INDEXES, &[name])? {
                let index_name = value(&index, 0)?;
                let mut properties = properties(&index, &[(0, "name"), (1, "unique"), (2, "origin"), (3, "partial")]);
                properties.insert("table_name".into(), name.into());
                if let Some(without_rowid) = row[4].as_ref() {
                    properties.insert("without_rowid".into(), without_rowid.clone());
                }
                let keys = reader.query(catalog::INDEX_KEYS, &[index_name])?;
                index_rows.push(index_row(name, &index, &keys)?);
                properties.insert("keys".into(), serde_json::to_string(&keys).map_err(|_| invalid())?);
                if let Some(sql) = objects
                    .iter()
                    .find(|row| row[0].as_deref() == Some("index") && row[1].as_deref() == Some(index_name))
                    .and_then(|row| row[2].as_deref())
                {
                    properties.insert("definition_hash".into(), digest(sql.as_bytes()));
                }
                let catalog = NativeCatalogDefinition {
                    identity: NativeIdentity::new(index_name).qualified("schema", "main"),
                    object_type: "index".into(),
                    properties,
                    definition: None,
                    predicate: None,
                };
                out.push(catalog_counters(catalog));
            }
        }
        if table && matches!(dataset, FileDataset::Columns | FileDataset::ForeignKeys) {
            if row[3].as_deref() == Some("virtual") {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            let (sql, fields, typ): (&str, &[(usize, &str)], &str) = if dataset == FileDataset::Columns {
                (
                    catalog::COLUMNS,
                    &[
                        (0, "ordinal"),
                        (1, "name"),
                        (2, "declared_type"),
                        (3, "not_null"),
                        (5, "primary_key_order"),
                        (6, "hidden"),
                    ],
                    "column",
                )
            } else {
                (
                    catalog::FOREIGN_KEYS,
                    &[
                        (0, "id"),
                        (1, "sequence"),
                        (2, "parent_table"),
                        (3, "column"),
                        (4, "parent_column"),
                        (5, "on_delete"),
                        (6, "on_update"),
                        (7, "match"),
                    ],
                    "foreign-key-column",
                )
            };
            for item in reader.query(sql, &[name])? {
                if dataset == FileDataset::Columns {
                    column_rows.push(column_row(name, &item)?);
                } else {
                    foreign_keys.push(foreign_key_row(name, &item)?);
                }
                let id = serde_json::to_string(&(
                    name,
                    &item[0],
                    if dataset == FileDataset::ForeignKeys { item.get(1) } else { None },
                ))
                .map_err(|_| invalid())?;
                out.push(SelectedRow::Catalog(CatalogEvidence::Definition(Box::new(definition(
                    typ, &id, &item, fields, None,
                )))));
            }
        }
        if out.len() > budget.max_snapshot_rows as usize {
            return Err(CollectionStop::RowLimit.error());
        }
    }
    Ok(match dataset {
        FileDataset::Tables => ReadRows::Tables(schema_rows),
        FileDataset::Objects => ReadRows::Objects(schema_rows),
        FileDataset::Triggers => ReadRows::Triggers(schema_rows),
        FileDataset::Indexes => ReadRows::Indexes(index_rows),
        FileDataset::Columns => ReadRows::Columns(column_rows),
        FileDataset::ForeignKeys => ReadRows::ForeignKeys(foreign_keys),
        _ => return Err(invalid()),
    })
}
fn statistics(reader: &mut impl Session, out: &mut Vec<SelectedRow>) -> Result<Option<Vec<Stat1Row>>> {
    if !catalog::exists(reader, STAT_SOURCE)? {
        return Ok(None);
    }
    let mut rows = Vec::new();
    for row in reader.query(catalog::STATISTICS, &[])? {
        let stats = Stat1Row::decode(value(&row, 0)?.into(), row[1].clone(), value(&row, 2)?)?;
        let id = serde_json::to_string(&(&row[0], &row[1])).map_err(|_| invalid())?;
        let counters = stats
            .estimates
            .iter()
            .enumerate()
            .map(|(i, n)| gauge(&format!("estimate-{i}"), *n, CounterUnit::Count, STAT_SOURCE, "stat"))
            .collect();
        out.push(counter(STAT_SOURCE, NativeIdentity::new(&id), counters));
        rows.push(stats);
    }
    Ok(Some(rows))
}
fn sequences(reader: &mut impl Session, out: &mut Vec<SelectedRow>) -> Result<Option<Vec<SequenceRow>>> {
    if !catalog::exists(reader, SEQUENCE_SOURCE)? {
        return Ok(None);
    }
    let mut rows = Vec::new();
    for row in reader.query(SEQUENCES, &[])? {
        let name = value(&row, 0)?;
        let last = field::<u64>(&row, 1)?;
        rows.push(SequenceRow { table: name.into(), last_rowid: Counter::new(last) });
        out.push(counter(
            SEQUENCE_SOURCE,
            NativeIdentity::new(name),
            vec![gauge("last-rowid", Counter::new(last), CounterUnit::Count, SEQUENCE_SOURCE, "seq")],
        ));
    }
    Ok(Some(rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::native_counters::MeasurementValue;
    use culprit_model::{
        Digest,
        plan::{DefinitionPayload, PayloadUnavailable},
    };

    fn retained(name: &str, value: &str, nature: SettingNature) -> SettingObservation {
        let row = PragmaRow { pragma: FilePragma::from_name(name).unwrap(), raw: value.into() };
        SettingObservation { nature, ..row.into() }
    }

    #[test]
    fn every_selected_pragma_round_trips_without_promoting_measurements_to_configuration() {
        for pragma in FilePragma::ALL {
            let (raw, measurement) = match pragma {
                FilePragma::JournalMode => ("wal", false),
                FilePragma::AutoVacuum => ("2", false),
                FilePragma::PageSize => ("4096", false),
                FilePragma::PageCount => ("128", true),
                FilePragma::FreelistCount => ("0", true),
                FilePragma::Encoding => ("UTF-8", false),
            };
            let saved = SettingObservation::from(PragmaRow { pragma, raw: raw.into() });
            let projection = project_retained_setting(&saved, true).unwrap();
            if measurement {
                assert!(projection.is_none());
                assert!(project_retained_setting(&saved, false).is_err());
            } else {
                let setting = projection.unwrap();
                assert_eq!(setting.name, pragma.name());
                assert_eq!(setting.value, raw);
                assert_eq!(project_retained_setting(&saved, false).unwrap(), Some(setting));
            }
        }
    }

    #[test]
    fn retained_setting_distinguishes_all_setting_natures_for_configuration_and_measurement_pragmas() {
        for for_checks in [true, false] {
            let config =
                project_retained_setting(&retained("journal_mode", "wal", SettingNature::Configuration), for_checks)
                    .unwrap()
                    .unwrap();
            assert_eq!(config.name, "journal_mode");
            assert_eq!(config.value, "wal");
            assert_eq!(config.scope, "database");

            for rejected in [SettingNature::State, SettingNature::Measurement, SettingNature::Unknown] {
                let error =
                    project_retained_setting(&retained("journal_mode", "wal", rejected), for_checks).unwrap_err();
                assert_eq!(
                    culprit_protocol::CollectionStop::from_error(&error),
                    culprit_protocol::CollectionStop::InvalidPage,
                    "journal_mode {rejected:?} for_checks={for_checks}"
                );
            }

            for rejected in [SettingNature::Configuration, SettingNature::State, SettingNature::Unknown] {
                let error = project_retained_setting(&retained("page_count", "128", rejected), for_checks).unwrap_err();
                assert_eq!(
                    culprit_protocol::CollectionStop::from_error(&error),
                    culprit_protocol::CollectionStop::InvalidPage,
                    "page_count {rejected:?} for_checks={for_checks}"
                );
            }
        }

        assert!(
            project_retained_setting(&retained("page_count", "128", SettingNature::Measurement), true)
                .unwrap()
                .is_none()
        );
        let error =
            project_retained_setting(&retained("page_count", "128", SettingNature::Measurement), false).unwrap_err();
        assert_eq!(culprit_protocol::CollectionStop::from_error(&error), culprit_protocol::CollectionStop::InvalidPage);

        let mut wrong_source = retained("journal_mode", "wal", SettingNature::Configuration);
        wrong_source.source = "other".into();
        assert!(project_retained_setting(&wrong_source, true).is_err());

        let mut with_default = retained("journal_mode", "wal", SettingNature::Configuration);
        with_default.default_source = SettingDefaultSource::NativeValue;
        with_default.default_value = Some("delete".into());
        assert!(with_default.is_valid());
        assert!(project_retained_setting(&with_default, true).is_err());
    }

    #[test]
    fn replay_keeps_empty_wal_distinct_from_the_other_operational_gauges() {
        let zero = Counter::new(0);
        let mut point = counter_set(
            NativeIdentity::new("wal-file"),
            vec![gauge("wal-file-bytes", zero, CounterUnit::Bytes, "wal-file", "bytes")],
        );
        let wal = retained_wal(&point).unwrap();
        assert_eq!(wal.wal_bytes, Some(0.0));
        assert!(wal.before.is_none());
        let pages = counter_set(
            NativeIdentity::new("page_count"),
            vec![gauge("page_count", zero, CounterUnit::Count, FILE_SOURCE, "page_count")],
        );
        assert!(retained_wal(&pages).is_none());
        point.counters[0].native_name = "count".into();
        assert!(retained_wal(&point).is_none());
        point.counters[0].native_name = "bytes".into();
        point.counters[0].unit = CounterUnit::Count;
        assert!(retained_wal(&point).is_none());
        point.counters[0].unit = CounterUnit::Bytes;
        point.counters.push(point.counters[0].clone());
        assert!(retained_wal(&point).is_none());
    }

    #[test]
    fn table_capture_binds_same_object_and_hash_without_carrying_ddl() {
        let ddl = "CREATE TABLE orders (id INTEGER)";
        let catalog = definition("table", "orders", &NativeRow::new(), &[], Some(ddl));
        let SelectedRow::Catalog(CatalogEvidence::Counters(point)) = catalog_counters(catalog) else { panic!() };
        assert!(point.is_valid());
        assert_eq!(point.catalog.identity, point.counters.identity);
        assert_eq!(point.catalog.identity.qualifiers["schema"], "main");
        assert_eq!(point.counters.properties["object_type"], "table");
        assert!(point.counters.counters.is_empty());
        let expression = point.catalog.definition.unwrap();
        assert_eq!(expression.native_sha256, Some(Digest::sha256(ddl.as_bytes())));
        assert_eq!(expression.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    }

    #[test]
    fn replay_decodes_the_selected_statistic_and_sequence_with_their_native_units() {
        let mut point = counter_set(
            NativeIdentity::new(r#"["orders","idx"]"#),
            vec![
                gauge("estimate-1", Counter::new(5), CounterUnit::Count, STAT_SOURCE, "stat"),
                gauge("estimate-0", Counter::new(12), CounterUnit::Count, STAT_SOURCE, "stat"),
            ],
        );
        let stat = crate::catalog_section::statistics(&point).unwrap();
        assert_eq!(stat.table, "orders");
        assert_eq!(stat.estimates, [Counter::new(12), Counter::new(5)]);
        point.counters[0].key = "estimate-2".into();
        assert!(crate::catalog_section::statistics(&point).is_err());
        let last = Counter::new(9_007_199_254_740_993);
        let mut point = counter_set(
            NativeIdentity::new("orders"),
            vec![gauge("last-rowid", last, CounterUnit::Count, SEQUENCE_SOURCE, "seq")],
        );
        assert_eq!(crate::catalog_section::sequence(&point).unwrap().last_rowid, last);
        point.counters[0].unit = CounterUnit::Bytes;
        assert!(crate::catalog_section::sequence(&point).is_err());
    }

    #[test]
    fn catalog_counters_are_accepted_only_for_empty_tables_and_indexes() {
        assert!(accepts_catalog_counters(FileDataset::Tables, "table", 0));
        assert!(accepts_catalog_counters(FileDataset::Indexes, "index", 0));
        assert!(!accepts_catalog_counters(FileDataset::Tables, "table", 1));
        assert!(!accepts_catalog_counters(FileDataset::Objects, "table", 0));
        assert!(!accepts_catalog_counters(FileDataset::Triggers, "trigger", 0));
    }

    #[test]
    fn accepts_counter_set_enforces_gauge_nature_u64_values_and_dataset_units() {
        let make = |identity: &str, samples: Vec<NativeCounterSample>| NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new(identity),
            scope: MeasurementScope::Database,
            counters: samples,
            properties: BTreeMap::new(),
        };
        let sample = |key: &str, value: u64, unit: CounterUnit, object: &str, name: &str| {
            NativeCounterSample::gauge(key, value, unit, MeasurementScope::Database, object, name)
        };

        assert!(!accepts_counter_set(FileDataset::Operational, &make("page_size", vec![])));
        assert!(accepts_counter_set(
            FileDataset::Operational,
            &make("page_size", vec![sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Operational,
            &make("page_count", vec![sample("page_count", 10, CounterUnit::Count, FILE_SOURCE, "page_count")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Operational,
            &make("wal-file", vec![sample("wal-file-bytes", 8192, CounterUnit::Bytes, "wal-file", "bytes")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Sequences,
            &make("orders", vec![sample("last-rowid", 99, CounterUnit::Count, SEQUENCE_SOURCE, "seq")]),
        ));
        assert!(accepts_counter_set(
            FileDataset::Statistics,
            &make("[\"orders\",\"idx\"]", vec![sample("estimate-127", 50, CounterUnit::Count, STAT_SOURCE, "stat")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Statistics,
            &make("[\"orders\",\"idx\"]", vec![sample("estimate-128", 50, CounterUnit::Count, STAT_SOURCE, "stat")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Statistics,
            &make("[\"orders\",\"idx\"]", vec![sample("estimate-00", 50, CounterUnit::Count, STAT_SOURCE, "stat")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Operational,
            &make("page_size", vec![sample("page_size", 4096, CounterUnit::Count, FILE_SOURCE, "page_size")]),
        ));
        assert!(!accepts_counter_set(
            FileDataset::Settings,
            &make("page_size", vec![sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size")]),
        ));

        let mut wrong_nature = sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size");
        wrong_nature.nature = CounterNature::Cumulative;
        assert!(!accepts_counter_set(FileDataset::Operational, &make("page_size", vec![wrong_nature])));

        let mut real_value = sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size");
        real_value.value = MeasurementValue::Real(4096.0);
        assert!(!accepts_counter_set(FileDataset::Operational, &make("page_size", vec![real_value])));

        for bad in ["-1", "18446744073709551616", "not-a-number"] {
            let original =
                make("page_size", vec![sample("page_size", 4096, CounterUnit::Bytes, FILE_SOURCE, "page_size")]);
            assert!(accepts_counter_set(FileDataset::Operational, &original));
            let mut wire = serde_json::to_value(&original).unwrap();
            wire["counters"][0]["value"]["value"] = serde_json::json!(bad);
            assert!(serde_json::from_value::<NativeCounterSet>(wire).is_err());
        }
    }
}
