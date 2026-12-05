//! Bounded native file recipes. No destination, scheduler or asynchronous worker ownership.
use super::*;
use crate::file::FileIdentity;
use crate::native;
use culprit_core::read_adapter::SnapshotScope;
use culprit_core::{MeasurementScope, telemetry::*};
use culprit_model::{Counter, UtcInstant, coverage::StateSourceCoverage as TypedCoverage};
use culprit_protocol::{CapturedRead, CapturedReadFields, CollectionDescriptionFields, ObservationFrame, Sample};
use culprit_sqlite_knowledge::{
    catalog::{
        ColumnRow, ForeignKeyRow, IndexKey, IndexOrigin, IndexRow, ObjectKind, SCHEMA_CONTAINS, SEQUENCES, SchemaRow,
        SequenceRow, Stat1Row,
    },
    file::{CLOCK_SQL, FileHealth, FilePragma, JournalMode, PragmaRow, PragmaValue},
    reads::{self, DeclaredRead, FILE_SOURCE, FileScope, SCHEMA_SOURCE, SEQUENCE_SOURCE, STAT_SOURCE},
};
use rusqlite::Connection;
use std::{collections::BTreeMap, path::Path};
pub(crate) struct Captured {
    pub(crate) identity: FileIdentity,
    pub(crate) description: CollectionDescription,
    pub(crate) records: Vec<TelemetryRecord>,
    pub(crate) until: String,
    pub(crate) scope: SnapshotScope,
}
pub(crate) fn source_name(dataset: SnapshotDataset) -> &'static str {
    match dataset {
        SnapshotDataset::Settings | SnapshotDataset::Operational => FILE_SOURCE,
        SnapshotDataset::Statistics => STAT_SOURCE,
        SnapshotDataset::Sequences => SEQUENCE_SOURCE,
        _ => SCHEMA_SOURCE,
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
    identity: &'a FileIdentity,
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
            (rows, TypedCoverage::collected(E::READ.source.into(), count))
        } else {
            (Vec::new(), TypedCoverage::not_applicable(E::READ.source.into()))
        };
        let observed_at = observed_until.clone();
        let database = self.identity.database.clone();
        let read: CapturedRead<E> = CapturedReadFields {
            description: CollectionDescriptionFields {
                source: source.clone(),
                target: database.clone().into(),
                scope: FileScope { database },
                partition: culprit_protocol::SourcePartition::Target,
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

fn clock(reader: &mut CatalogReader<'_>) -> Result<String> {
    let rows = reader.query(CLOCK_SQL, [])?;
    rows.first()
        .and_then(|row| row.first())
        .and_then(Clone::clone)
        .filter(|time| canonical_time(time).is_ok())
        .ok_or_else(native::invalid)
}
pub(crate) fn capture(
    conn: &mut Connection,
    path: &Path,
    identity: FileIdentity,
    dataset: SnapshotDataset,
    budget: &CollectionBudget,
    accounting: crate::read::FileAccounting,
) -> Result<Captured> {
    identity.bound_to(conn, path)?;
    let tx = accounting.statement("BEGIN DEFERRED", &Default::default(), || {
        conn.transaction().map_err(|error| crate::map_error(&error))
    })?;
    let mut reader = CatalogReader::new(&tx, budget, accounting.clone());
    let result = (|| {
        let start = clock(&mut reader)?;
        let mut records = vec![];
        let sampled = match dataset {
            SnapshotDataset::Settings | SnapshotDataset::Operational => {
                settings(&mut reader, path, dataset, &mut records)?
            }
            SnapshotDataset::Statistics => ReadRows::Statistics(statistics(&mut reader, &mut records)?),
            SnapshotDataset::Sequences => ReadRows::Sequences(sequences(&mut reader, &mut records)?),
            _ => schema(&mut reader, dataset, budget, &mut records)?,
        };
        let until = clock(&mut reader)?;
        identity.bound_to(&tx, path)?;
        Ok::<_, culprit_core::Error>((start, until, records, sampled))
    })();
    // Explicit rollback before file close and before the first destination-facing page.
    let rollback =
        accounting.cleanup("ROLLBACK", &Default::default(), || tx.rollback().map_err(|error| crate::map_error(&error)));
    let (start, until, records, sampled) = result?;
    rollback?;
    let applicable = sampled.validate(FileObservation { identity: &identity, start: &start, until: &until, budget })?;
    Ok(Captured {
        description: CollectionDescription {
            partition: culprit_core::telemetry::SourcePartition::Target,
            target: identity.database.clone().into(),
            source: source_name(dataset).into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset,
                observed_from: start,
                sources: vec![source_name(dataset).into()],
            }),
        },
        identity,
        records,
        until,
        scope: if applicable {
            SnapshotScope::Available { source: source_name(dataset).into(), complete: true, error_code: None }
        } else {
            SnapshotScope::NotApplicable { source: source_name(dataset).into() }
        },
    })
}
fn settings(
    reader: &mut CatalogReader<'_>,
    path: &Path,
    dataset: SnapshotDataset,
    out: &mut Vec<TelemetryRecord>,
) -> Result<ReadRows> {
    let rows = FilePragma::ALL
        .into_iter()
        .map(|pragma| {
            let values = reader.query(&pragma.sql(), [])?;
            let raw = values.first().and_then(|row| row.first()).and_then(Clone::clone).ok_or_else(native::invalid)?;
            Ok(PragmaRow { pragma, raw })
        })
        .collect::<Result<Vec<_>>>()?;
    if dataset == SnapshotDataset::Settings {
        for row in &rows {
            let name = row.pragma.name();
            out.push(TelemetryRecord::Setting(SettingObservation {
                source: FILE_SOURCE.into(),
                namespace: "main.file".into(),
                name: name.into(),
                scope: MeasurementScope::Database,
                nature: if matches!(row.pragma, FilePragma::PageCount | FilePragma::FreelistCount) {
                    SettingNature::Measurement
                } else {
                    SettingNature::Configuration
                },
                value: Some(row.raw.clone()),
                value_in_use: None,
                value_for_secondary: None,
                unit: None,
                native_context: Some("file".into()),
                native_source: None,
                pending_restart: None,
                native_is_default: None,
                default_value: None,
                default_source: SettingDefaultSource::Unknown,
            }));
        }
        return Ok(ReadRows::Settings(rows));
    }

    let pragma_value = |key| rows.iter().find(|row| row.pragma == key).ok_or_else(native::invalid)?.value();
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
        wal_bytes: (journal_mode == JournalMode::Wal).then(|| native::wal_bytes(path).map(Counter::new)).transpose()?,
    };
    for (pragma, count, unit) in [
        (FilePragma::PageSize, health.page_size, CounterUnit::Bytes),
        (FilePragma::PageCount, health.pages, CounterUnit::Count),
        (FilePragma::FreelistCount, health.free_pages, CounterUnit::Count),
    ] {
        let name = pragma.name();
        out.push(counter(
            FILE_SOURCE,
            NativeIdentity::new(name),
            vec![NativeCounterSample::gauge(name, count.get(), unit, MeasurementScope::Database, FILE_SOURCE, name)],
        )?);
    }
    if let Some(bytes) = health.wal_bytes {
        out.push(counter(
            FILE_SOURCE,
            NativeIdentity::new("wal-file"),
            vec![NativeCounterSample::gauge(
                "wal-file-bytes",
                bytes.get(),
                CounterUnit::Bytes,
                MeasurementScope::Database,
                "wal-file",
                "bytes",
            )],
        )?);
    }
    Ok(ReadRows::Operational(health))
}
fn counter(source: &str, identity: NativeIdentity, counters: Vec<NativeCounterSample>) -> Result<TelemetryRecord> {
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity,
        scope: MeasurementScope::Database,
        counters,
        properties: BTreeMap::new(),
    };
    Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
        source,
        counters.key()?,
        culprit_core::ObservationBody::CounterSet(Box::new(counters)),
    )))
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
        properties: native::properties(row, fields),
        definition: ddl.map(|raw| CatalogExpression {
            native_sha256: Some(digest(raw.as_bytes())),
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        }),
        predicate: None,
    }
}
fn catalog_record(catalog: NativeCatalogDefinition) -> Result<TelemetryRecord> {
    Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
        SCHEMA_SOURCE.into(),
        ObjectDefinitionFact::NativeCatalog(Box::new(catalog)),
    )?))
}
fn catalog_counters(catalog: NativeCatalogDefinition) -> Result<TelemetryRecord> {
    let counters = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: catalog.identity.clone(),
        scope: MeasurementScope::Database,
        counters: vec![],
        properties: BTreeMap::from([("object_type".into(), catalog.object_type.clone())]),
    };
    Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
        SCHEMA_SOURCE,
        catalog.key()?,
        culprit_core::ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters })),
    )))
}
fn value(row: &NativeRow, index: usize) -> Result<&str> {
    row.get(index).and_then(Option::as_deref).ok_or_else(native::invalid)
}
fn field<T: std::str::FromStr>(row: &NativeRow, index: usize) -> Result<T> {
    value(row, index)?.parse().map_err(|_| invalid())
}

fn flag(row: &NativeRow, index: usize) -> Result<bool> {
    match value(row, index)? {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(invalid()),
    }
}

fn schema_row(row: &NativeRow) -> Result<SchemaRow> {
    let kind = match value(row, 0)? {
        "table" => ObjectKind::Table,
        "index" => ObjectKind::Index,
        "view" => ObjectKind::View,
        "trigger" => ObjectKind::Trigger,
        _ => return Err(invalid()),
    };
    Ok(SchemaRow {
        kind,
        name: value(row, 1)?.into(),
        table: value(row, 5)?.into(),
        root_page: row[6].as_ref().map(|_| field::<u64>(row, 6).map(Counter::new)).transpose()?,
        without_rowid: row[4].as_ref().map(|_| flag(row, 4)).transpose()?,
        virtual_table: row[3].as_deref() == Some("virtual"),
        definition: row[2].clone(),
    })
}

fn index_row(table: &str, row: &NativeRow, keys: &[NativeRow]) -> Result<IndexRow> {
    let origin = match value(row, 2)? {
        "c" => IndexOrigin::Create,
        "u" => IndexOrigin::Unique,
        "pk" => IndexOrigin::PrimaryKey,
        _ => return Err(invalid()),
    };
    Ok(IndexRow {
        table: table.into(),
        name: value(row, 0)?.into(),
        unique: flag(row, 1)?,
        origin,
        partial: flag(row, 3)?,
        keys: keys
            .iter()
            .map(|key| {
                Ok(IndexKey {
                    ordinal: field(key, 0)?,
                    column: key[1].clone(),
                    descending: flag(key, 2)?,
                    collation: key[3].clone(),
                    column_id: field(key, 4)?,
                })
            })
            .collect::<Result<_>>()?,
    })
}

fn column_row(table: &str, row: &NativeRow) -> Result<ColumnRow> {
    Ok(ColumnRow {
        table: table.into(),
        ordinal: field(row, 0)?,
        name: value(row, 1)?.into(),
        declared_type: value(row, 2)?.into(),
        not_null: flag(row, 3)?,
        default_expression: row[4].clone(),
        primary_key_position: field(row, 5)?,
        hidden: field(row, 6)?,
    })
}

fn foreign_key_row(table: &str, row: &NativeRow) -> Result<ForeignKeyRow> {
    Ok(ForeignKeyRow {
        table: table.into(),
        id: field(row, 0)?,
        ordinal: field(row, 1)?,
        parent_table: value(row, 2)?.into(),
        column: value(row, 3)?.into(),
        parent_column: row[4].clone(),
        on_delete: value(row, 5)?.into(),
        on_update: value(row, 6)?.into(),
    })
}

fn schema(
    reader: &mut CatalogReader<'_>,
    dataset: SnapshotDataset,
    budget: &CollectionBudget,
    out: &mut Vec<TelemetryRecord>,
) -> Result<ReadRows> {
    let objects = reader.query(native::SCHEMA, [])?;
    let mut schema_rows = Vec::new();
    let mut index_rows = Vec::new();
    let mut column_rows = Vec::new();
    let mut foreign_keys = Vec::new();
    for row in &objects {
        let kind = value(row, 0)?;
        let name = value(row, 1)?;
        let table = kind == "table";
        let selected = match dataset {
            SnapshotDataset::Tables => table,
            SnapshotDataset::Indexes => false,
            SnapshotDataset::Triggers => kind == "trigger",
            SnapshotDataset::Objects => true,
            _ => false,
        };
        if selected {
            schema_rows.push(schema_row(row)?);
            // CHECK clauses stay in the hashed table definition; evaluating/deparsing SQL is never part of a poll.
            let catalog = definition(
                kind,
                name,
                row,
                &[(1, "name"), (3, "table_kind"), (4, "without_rowid"), (5, "table_name"), (6, "root_page")],
                row[2].as_deref(),
            );
            out.push(if dataset == SnapshotDataset::Tables {
                catalog_counters(catalog)?
            } else {
                catalog_record(catalog)?
            });
        }
        if table && dataset == SnapshotDataset::Indexes {
            for index in reader.query(native::INDEXES, [name])? {
                let index_name = value(&index, 0)?;
                let mut properties =
                    native::properties(&index, &[(0, "name"), (1, "unique"), (2, "origin"), (3, "partial")]);
                properties.insert("table_name".into(), name.into());
                let keys = reader.query(native::INDEX_KEYS, [index_name])?;
                index_rows.push(index_row(name, &index, &keys)?);
                properties.insert("keys".into(), serde_json::to_string(&keys).map_err(|_| native::invalid())?);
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
                out.push(catalog_counters(catalog)?);
            }
        }
        if table && matches!(dataset, SnapshotDataset::Columns | SnapshotDataset::ForeignKeys) {
            if row[3].as_deref() == Some("virtual") {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            let (sql, fields, typ): (&str, &[(usize, &str)], &str) = if dataset == SnapshotDataset::Columns {
                (
                    native::COLUMNS,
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
                    native::FOREIGN_KEYS,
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
            for item in reader.query(sql, [name])? {
                if dataset == SnapshotDataset::Columns {
                    column_rows.push(column_row(name, &item)?);
                } else {
                    foreign_keys.push(foreign_key_row(name, &item)?);
                }
                let id = serde_json::to_string(&(
                    name,
                    &item[0],
                    if dataset == SnapshotDataset::ForeignKeys { item.get(1) } else { None },
                ))
                .map_err(|_| native::invalid())?;
                out.push(catalog_record(definition(typ, &id, &item, fields, None))?);
            }
        }
        if out.len() > budget.max_snapshot_rows as usize {
            return Err(CollectionStop::RowLimit.error());
        }
    }
    Ok(match dataset {
        SnapshotDataset::Tables => ReadRows::Tables(schema_rows),
        SnapshotDataset::Objects => ReadRows::Objects(schema_rows),
        SnapshotDataset::Triggers => ReadRows::Triggers(schema_rows),
        SnapshotDataset::Indexes => ReadRows::Indexes(index_rows),
        SnapshotDataset::Columns => ReadRows::Columns(column_rows),
        SnapshotDataset::ForeignKeys => ReadRows::ForeignKeys(foreign_keys),
        _ => return Err(invalid()),
    })
}
fn exists(reader: &mut CatalogReader<'_>, name: &str) -> Result<bool> {
    Ok(!reader.query(SCHEMA_CONTAINS, [name])?.is_empty())
}
fn statistics(reader: &mut CatalogReader<'_>, out: &mut Vec<TelemetryRecord>) -> Result<Option<Vec<Stat1Row>>> {
    if !exists(reader, "sqlite_stat1")? {
        return Ok(None);
    }
    let mut rows = Vec::new();
    for row in reader.query(native::STATISTICS, [])? {
        let stats = Stat1Row::decode(value(&row, 0)?.into(), row[1].clone(), value(&row, 2)?)?;
        let id = serde_json::to_string(&(&row[0], &row[1])).map_err(|_| native::invalid())?;
        let counters = stats
            .estimates
            .iter()
            .enumerate()
            .map(|(i, n)| {
                NativeCounterSample::gauge(
                    &format!("estimate-{i}"),
                    n.get(),
                    CounterUnit::Count,
                    MeasurementScope::Database,
                    STAT_SOURCE,
                    "stat",
                )
            })
            .collect();
        out.push(counter(STAT_SOURCE, NativeIdentity::new(&id), counters)?);
        rows.push(stats);
    }
    Ok(Some(rows))
}
fn sequences(reader: &mut CatalogReader<'_>, out: &mut Vec<TelemetryRecord>) -> Result<Option<Vec<SequenceRow>>> {
    if !exists(reader, SEQUENCE_SOURCE)? {
        return Ok(None);
    }
    let mut rows = Vec::new();
    for row in reader.query(SEQUENCES, [])? {
        let name = value(&row, 0)?;
        let last = field::<u64>(&row, 1)?;
        rows.push(SequenceRow { table: name.into(), last_rowid: Counter::new(last) });
        out.push(counter(
            SEQUENCE_SOURCE,
            NativeIdentity::new(name),
            vec![NativeCounterSample::gauge(
                "last-rowid",
                last,
                CounterUnit::Count,
                MeasurementScope::Database,
                SEQUENCE_SOURCE,
                "seq",
            )],
        )?);
    }
    Ok(Some(rows))
}

#[cfg(test)]
mod tests {
    use culprit_sqlite_knowledge::catalog::statistics_estimates;
    #[test]
    fn statistics_preserve_exact_estimates_and_reject_malformed_native_data() {
        assert_eq!(
            statistics_estimates("18446744073709551615 12 1 unordered noskipscan sz=30")
                .unwrap()
                .into_iter()
                .map(culprit_model::Counter::get)
                .collect::<Vec<_>>(),
            vec![u64::MAX, 12, 1]
        );
        for invalid in ["", "12 -1", "12 18446744073709551616", "12 private-value", "12 unordered 4", "12 sz=no"] {
            assert!(statistics_estimates(invalid).is_err(), "{invalid}");
        }
    }
}
