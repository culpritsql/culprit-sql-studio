//! Extension catalog reads. A logical hypertable is not the physical parent heap.

use std::collections::BTreeMap;

use crate::scan::{ScanCatalog, ScanOperations};
use culprit_model::{
    Counter, GrammarProfile, Result, SourceState,
    catalog::{TableDdlSource, TableStorage},
    own_facts::{OwnTable, ShareOwn},
    redact::public,
};
use culprit_postgres_portable::UNRESOLVED_TABLE_KIND;

use culprit_protocol::{CollectionStop, NativeRow};

pub mod jobs;

const HYPERTABLE_KIND: &str = "hypertable";

fn managed_table(kind: Option<&str>) -> bool {
    matches!(kind, Some(HYPERTABLE_KIND | UNRESOLVED_TABLE_KIND))
}

pub fn table_ddl_source(kind: Option<&str>) -> TableDdlSource {
    if managed_table(kind) {
        TableDdlSource::Unavailable(culprit_model::message!("ui.schema_model.timescale"))
    } else {
        TableDdlSource::catalog()
    }
}

/// A unique key must cover all dimensions of the target hypertable. A missing
/// or incomplete catalog cannot establish that the proposed key is legal.
pub fn permits_drift_index(
    kind: Option<&str>,
    storage: Option<&HypertableStorage>,
    unique: bool,
    keys: &[&str],
) -> bool {
    !unique
        || !managed_table(kind)
        || storage.is_some_and(|table| {
            !table.dimensions.is_empty() && table.dimensions.iter().all(|d| keys.contains(&d.as_str()))
        })
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct Hypertable {
    pub schema_name: String,
    pub table_name: String,
    pub num_chunks: Option<Counter>,
    pub compressed_chunks: Option<Counter>,
    pub compression_enabled: bool,
    pub dimensions: Vec<String>,
    pub rows: Option<f64>,
    pub table_bytes: Option<Counter>,
    pub index_bytes: Option<Counter>,
    pub toast_bytes: Option<Counter>,
    pub total_bytes: Option<Counter>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct Chunk {
    pub hypertable_schema: String,
    pub hypertable_name: String,
    pub chunk_schema: String,
    pub chunk_name: String,
    pub is_compressed: bool,
    pub rows: Option<f64>,
    pub table_bytes: Option<Counter>,
    pub index_bytes: Option<Counter>,
    pub toast_bytes: Option<Counter>,
    pub total_bytes: Option<Counter>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct IndexSize {
    pub schema_name: String,
    pub table_name: String,
    pub indexname: String,
    pub bytes: Option<Counter>,
}

/// Only a successful complete inventory can establish absence.
pub enum ExtensionRead<Row> {
    Absent,
    Denied,
    Partial(Vec<Row>),
    Complete(Vec<Row>),
}

impl<Row> ExtensionRead<Row> {
    pub fn state(&self) -> SourceState {
        match self {
            Self::Absent => SourceState::NotApplicable,
            Self::Denied => SourceState::Unavailable,
            Self::Partial(_) => SourceState::Partial,
            Self::Complete(rows) if rows.is_empty() => SourceState::Empty,
            Self::Complete(_) => SourceState::Collected,
        }
    }

    pub fn complete(&self) -> Option<&[Row]> {
        match self {
            Self::Complete(rows) => Some(rows),
            _ => None,
        }
    }
}

pub fn managed_schema(schema: &str) -> bool {
    schema.starts_with("_timescaledb_") || schema == "timescaledb_information"
}

/// Distributed replies repeat metadata and row estimates but report bytes per participant.
pub fn hypertable_sizes(rows: &ExtensionRead<Hypertable>) -> Option<BTreeMap<(&str, &str), Hypertable>> {
    let mut groups = BTreeMap::<_, Hypertable>::new();
    for row in rows.complete()? {
        let entry = groups.entry((row.schema_name.as_str(), row.table_name.as_str()));
        use std::collections::btree_map::Entry;
        match entry {
            Entry::Vacant(slot) => {
                slot.insert(row.clone());
            }
            Entry::Occupied(mut slot) => {
                let current = slot.get_mut();
                if current.dimensions != row.dimensions || current.compression_enabled != row.compression_enabled {
                    return None;
                }
                current.table_bytes = sum(current.table_bytes, row.table_bytes);
                current.index_bytes = sum(current.index_bytes, row.index_bytes);
                current.toast_bytes = sum(current.toast_bytes, row.toast_bytes);
                current.total_bytes = sum(current.total_bytes, row.total_bytes);
            }
        }
    }
    Some(groups)
}

fn sum(a: Option<Counter>, b: Option<Counter>) -> Option<Counter> {
    a?.get().checked_add(b?.get()).map(Counter::new)
}

pub fn hypertables_sql(extension_schema: &str, limit: u32) -> culprit_model::Result<String> {
    let grammar = culprit_postgres_portable::PROFILE.grammar();
    let approx = crate::family::QuotedRelation::strict_schema(grammar, extension_schema, "approximate_row_count")?;
    let detailed = crate::family::QuotedRelation::strict_schema(grammar, extension_schema, "hypertable_detailed_size")?;
    let limit = crate::bounded_rows(limit);
    Ok(format!(
        "SELECT h.hypertable_schema AS schema_name, h.hypertable_name AS table_name,
                h.num_chunks, h.compression_enabled,
                (SELECT count(*) FROM timescaledb_information.chunks c
                  WHERE c.hypertable_schema = h.hypertable_schema AND c.hypertable_name = h.hypertable_name
                    AND c.is_compressed) AS compressed_chunks,
                (SELECT string_agg(d.column_name, chr(31) ORDER BY d.dimension_number)
                   FROM timescaledb_information.dimensions d
                  WHERE d.hypertable_schema = h.hypertable_schema AND d.hypertable_name = h.hypertable_name) AS dimensions,
                {approx}(to_regclass(format('%I.%I', h.hypertable_schema, h.hypertable_name))) AS rows,
                sizes.table_bytes, sizes.index_bytes, sizes.toast_bytes, sizes.total_bytes
           FROM timescaledb_information.hypertables h
           LEFT JOIN LATERAL {detailed}(to_regclass(format('%I.%I', h.hypertable_schema, h.hypertable_name))) sizes ON true
          WHERE h.hypertable_schema !~ '^_timescaledb_' LIMIT {limit}"
    ))
}

pub fn chunks_sql(extension_schema: &str, limit: u32) -> culprit_model::Result<String> {
    let grammar = culprit_postgres_portable::PROFILE.grammar();
    let approx = crate::family::QuotedRelation::strict_schema(grammar, extension_schema, "approximate_row_count")?;
    let detailed = crate::family::QuotedRelation::strict_schema(grammar, extension_schema, "chunks_detailed_size")?;
    let limit = crate::bounded_rows(limit);
    Ok(format!(
        "SELECT h.hypertable_schema, h.hypertable_name, sizes.chunk_schema, sizes.chunk_name,
                c.is_compressed, sizes.table_bytes, sizes.index_bytes, sizes.toast_bytes, sizes.total_bytes,
                {approx}(to_regclass(format('%I.%I', sizes.chunk_schema, sizes.chunk_name))) AS rows
           FROM timescaledb_information.hypertables h
           CROSS JOIN LATERAL {detailed}(to_regclass(format('%I.%I', h.hypertable_schema, h.hypertable_name))) sizes
           JOIN timescaledb_information.chunks c ON c.chunk_schema = sizes.chunk_schema AND c.chunk_name = sizes.chunk_name
          WHERE h.hypertable_schema !~ '^_timescaledb_' LIMIT {limit}"
    ))
}

pub fn indexes_sql(extension_schema: &str, limit: u32) -> culprit_model::Result<String> {
    let grammar = culprit_postgres_portable::PROFILE.grammar();
    let index_size = crate::family::QuotedRelation::strict_schema(grammar, extension_schema, "hypertable_index_size")?;
    let limit = crate::bounded_rows(limit);
    Ok(format!(
        "SELECT h.hypertable_schema AS schema_name, h.hypertable_name AS table_name, i.indexname,
                {index_size}(to_regclass(format('%I.%I', i.schemaname, i.indexname))) AS bytes
           FROM timescaledb_information.hypertables h
           JOIN pg_indexes i ON i.schemaname = h.hypertable_schema AND i.tablename = h.hypertable_name
          WHERE h.hypertable_schema !~ '^_timescaledb_' LIMIT {limit}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absence_denial_and_a_truncated_inventory_cannot_become_zero() {
        for (read, expected) in [
            (ExtensionRead::<Hypertable>::Absent, SourceState::NotApplicable),
            (ExtensionRead::Denied, SourceState::Unavailable),
            (ExtensionRead::Partial(vec![]), SourceState::Partial),
        ] {
            assert_eq!(read.state(), expected);
            assert!(hypertable_sizes(&read).is_none());
        }
        let empty = ExtensionRead::Complete(vec![]);
        assert_eq!(empty.state(), SourceState::Empty);
        assert!(hypertable_sizes(&empty).unwrap().is_empty());

        let row = Hypertable {
            schema_name: "public".into(),
            table_name: "orders".into(),
            num_chunks: Some(Counter::new(0)),
            compressed_chunks: None,
            compression_enabled: false,
            dimensions: vec![],
            rows: Some(0.0),
            table_bytes: Some(Counter::new(0)),
            index_bytes: None,
            toast_bytes: None,
            total_bytes: Some(Counter::new(0)),
        };
        let captured = ExtensionRead::Complete(vec![row]);
        let sizes = hypertable_sizes(&captured).unwrap();
        assert_eq!(sizes[&("public", "orders")].total_bytes, Some(Counter::new(0)));
        assert_eq!(sizes[&("public", "orders")].index_bytes, None);
    }
}

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// TimescaleDB's logical hypertable and the managed chunks holding its rows. Counts and dimensions come from its
/// information views; sizes on the owning TableStat include its chunks, including compressed storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct HypertableStorage {
    pub chunks: Option<u32>,
    pub compressed_chunks: Option<u32>,
    pub dimensions: Vec<String>,
    pub compression_enabled: bool,
    // Managed physical objects, kept apart from application tables so row/storage totals are never double-counted.
    pub chunk_details: Option<Vec<HypertableChunk>>,
}

/// Names, settings and counts.
impl ShareOwn for HypertableStorage {
    fn share(&mut self, _: &GrammarProfile) {
        let Self { chunks, compressed_chunks, dimensions, compression_enabled, chunk_details } = self;
        public((chunks, compressed_chunks, dimensions, compression_enabled, chunk_details));
    }
}

/// A plan reads the chunks, not the hypertable.
impl OwnTable for HypertableStorage {
    fn parts(&self) -> Vec<(&str, &str)> {
        self.chunk_details.iter().flatten().map(|chunk| (chunk.schema.as_str(), chunk.name.as_str())).collect()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct HypertableChunk {
    pub schema: String,
    pub name: String,
    pub rows: Option<f64>,
    pub total_bytes: Option<f64>,
    pub compressed: bool,
}

pub fn retain_application_catalog(catalog: &mut ScanCatalog, operations: &mut ScanOperations, database: &str) {
    catalog.tables.retain(|t| !managed_schema(&t.schema));
    catalog.hypertables.retain(|(schema, _), _| !managed_schema(schema));
    catalog.indexes.retain(|i| !managed_schema(&i.schema));
    catalog.columns.retain(|c| !managed_schema(&c.schema));
    catalog.foreign_keys.retain(|f| !managed_schema(&f.schema));
    catalog.statistics.retain(|s| !managed_schema(&s.schema));
    catalog.constraints.retain(|c| !managed_schema(&c.schema));
    // The database-wide freeze age still covers chunk heaps. Do not issue maintenance advice on managed chunks.
    operations.freeze_ages.retain(|age| age.subject == database || !age.subject.starts_with("_timescaledb_"));
    operations.timescale_filtered = true;
}

pub fn unresolved_catalog(catalog: &mut ScanCatalog) {
    for table in &mut catalog.tables {
        // PostgreSQL's own catalog says of a partitioned table what it is.
        table.kind.get_or_insert_with(|| UNRESOLVED_TABLE_KIND.into());
        clear_parent_counters(table);
        table.rows = None;
        table.total_bytes = None;
        table.data_bytes = None;
        table.index_bytes = None;
        table.storage = None;
    }
    for index in &mut catalog.indexes {
        index.reads = None;
        index.scans = None;
        index.writes = None;
        index.last_read = None;
        index.size_bytes = None;
    }
    for stat in &mut catalog.statistics {
        stat.rows = None;
        stat.modifications = None;
        stat.last_updated = None;
    }
}

fn clear_parent_counters(table: &mut culprit_model::catalog::TableStat) {
    table.in_row_bytes = None;
    table.lob_bytes = None;
    table.dead_rows = None;
    table.xid_age = None;
    table.last_vacuum = None;
    table.last_analyze = None;
    table.seq_scans = None;
    table.seq_rows_read = None;
    table.index_scans = None;
    table.inserts = None;
    table.updates = None;
    table.deletes = None;
    table.modifications_since_analyze = None;
}

fn bytes(value: Option<Counter>) -> Option<f64> {
    value.map(|count| count.get() as f64)
}

pub fn apply_hypertables(catalog: &mut ScanCatalog, rows: &BTreeMap<(&str, &str), Hypertable>) {
    for table in &mut catalog.tables {
        let Some(row) = rows.get(&(table.schema.as_str(), table.name.as_str())) else { continue };
        table.kind = Some(HYPERTABLE_KIND.into());
        table.rows = row.rows;
        table.total_bytes = bytes(row.total_bytes);
        table.index_bytes = bytes(row.index_bytes);
        table.data_bytes = bytes(row.table_bytes).zip(bytes(row.toast_bytes)).map(|(data, toast)| data + toast);
        let hypertable = HypertableStorage {
            chunks: row.num_chunks.and_then(|count| count.get().try_into().ok()),
            compressed_chunks: row.compressed_chunks.and_then(|count| count.get().try_into().ok()),
            dimensions: row.dimensions.clone(),
            compression_enabled: row.compression_enabled,
            chunk_details: None,
        };
        clear_parent_counters(table);
        table.storage.get_or_insert_with(TableStorage::default);
        catalog.hypertables.insert((table.schema.clone(), table.name.clone()), hypertable);
    }
}

pub fn assign_chunk_storage(catalog: &mut ScanCatalog, chunks: &[Chunk]) {
    let mut by_owner = BTreeMap::<(String, String), BTreeMap<(String, String), HypertableChunk>>::new();
    for row in chunks {
        let owner = (row.hypertable_schema.clone(), row.hypertable_name.clone());
        let chunk = HypertableChunk {
            schema: row.chunk_schema.clone(),
            name: row.chunk_name.clone(),
            rows: row.rows,
            total_bytes: bytes(row.total_bytes),
            compressed: row.is_compressed,
        };
        let key = (chunk.schema.clone(), chunk.name.clone());
        by_owner
            .entry(owner)
            .or_default()
            .entry(key)
            .and_modify(|old| {
                old.total_bytes = old.total_bytes.zip(chunk.total_bytes).map(|(a, b)| a + b);
            })
            .or_insert(chunk);
    }
    for (key, hypertable) in &mut catalog.hypertables {
        hypertable.chunk_details = Some(by_owner.remove(key).unwrap_or_default().into_values().collect());
    }
}
pub fn qualify_index_usage(catalog: &mut ScanCatalog, roots: &BTreeMap<(&str, &str), Hypertable>) {
    catalog.indexes.retain(|index| !managed_schema(&index.schema));
    for index in &mut catalog.indexes {
        if roots.contains_key(&(index.schema.as_str(), index.table.as_str())) {
            index.reads = None;
            index.scans = None;
            index.writes = None;
            index.last_read = None;
            index.counters_since = None;
            index.size_bytes = None;
        }
    }
}

pub fn apply_index_sizes(catalog: &mut ScanCatalog, indexes: &[IndexSize]) {
    for row in indexes {
        if let Some(index) = catalog
            .indexes
            .iter_mut()
            .find(|i| i.schema == row.schema_name && i.table == row.table_name && i.name == row.indexname)
        {
            index.size_bytes = bytes(row.bytes);
        }
    }
}

pub fn update_catalog_statistics(catalog: &mut ScanCatalog) {
    for stat in &mut catalog.statistics {
        if let Some(table) = catalog.tables.iter().find(|t| t.schema == stat.schema && t.name == stat.table) {
            stat.rows = table.rows;
            stat.modifications = table.modifications_since_analyze;
            stat.last_updated = table.last_analyze.clone();
        }
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
fn text(row: &impl NativeRow, alias: &str) -> Result<String> {
    row.value(alias).flatten().filter(|value| !value.is_empty()).map(str::to_owned).ok_or_else(invalid)
}
fn flag(row: &impl NativeRow, alias: &str) -> Result<bool> {
    match row.value(alias).flatten() {
        Some("t" | "true" | "on" | "1") => Ok(true),
        Some("f" | "false" | "off" | "0") => Ok(false),
        _ => Err(invalid()),
    }
}

fn counter(row: &impl NativeRow, alias: &str) -> Result<Option<Counter>> {
    row.value(alias).ok_or_else(invalid)?.map(Counter::parse).transpose()
}

fn rows(row: &impl NativeRow) -> Result<Option<f64>> {
    row.value("rows")
        .ok_or_else(invalid)?
        .map(|value| value.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0).ok_or_else(invalid))
        .transpose()
}

pub fn decode_hypertable(row: &impl NativeRow) -> Result<Hypertable> {
    Ok(Hypertable {
        schema_name: text(row, "schema_name")?,
        table_name: text(row, "table_name")?,
        rows: rows(row)?,
        num_chunks: counter(row, "num_chunks")?,
        compressed_chunks: counter(row, "compressed_chunks")?,
        dimensions: row
            .value("dimensions")
            .ok_or_else(invalid)?
            .map(|value| value.split('\u{1f}').map(str::to_owned).collect())
            .unwrap_or_default(),
        compression_enabled: flag(row, "compression_enabled")?,
        table_bytes: counter(row, "table_bytes")?,
        index_bytes: counter(row, "index_bytes")?,
        toast_bytes: counter(row, "toast_bytes")?,
        total_bytes: counter(row, "total_bytes")?,
    })
}

pub fn decode_chunk(row: &impl NativeRow) -> Result<Chunk> {
    Ok(Chunk {
        hypertable_schema: text(row, "hypertable_schema")?,
        hypertable_name: text(row, "hypertable_name")?,
        chunk_schema: text(row, "chunk_schema")?,
        chunk_name: text(row, "chunk_name")?,
        is_compressed: flag(row, "is_compressed")?,
        rows: rows(row)?,
        table_bytes: counter(row, "table_bytes")?,
        index_bytes: counter(row, "index_bytes")?,
        toast_bytes: counter(row, "toast_bytes")?,
        total_bytes: counter(row, "total_bytes")?,
    })
}

pub fn decode_index_size(row: &impl NativeRow) -> Result<IndexSize> {
    Ok(IndexSize {
        schema_name: text(row, "schema_name")?,
        table_name: text(row, "table_name")?,
        indexname: text(row, "indexname")?,
        bytes: counter(row, "bytes")?,
    })
}

#[cfg(test)]
mod native_storage_tests {
    use super::*;

    struct Row<'a>(&'a [(&'a str, Option<&'a str>)]);
    impl NativeRow for Row<'_> {
        fn value(&self, alias: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(column, _)| *column == alias).map(|(_, value)| *value)
        }
    }

    #[test]
    fn native_storage_distinguishes_null_from_an_absent_size_column() {
        let fields = [
            ("schema_name", Some("public")),
            ("table_name", Some("samples")),
            ("rows", Some("0")),
            ("num_chunks", Some("2")),
            ("compressed_chunks", None),
            ("dimensions", Some("measured_at")),
            ("compression_enabled", Some("t")),
            ("table_bytes", Some("9007199254740993")),
            ("index_bytes", Some("0")),
            ("toast_bytes", None),
            ("total_bytes", None),
        ];
        let native = decode_hypertable(&Row(&fields)).unwrap();
        assert_eq!(native.table_bytes.map(Counter::get), Some(9_007_199_254_740_993));
        assert_eq!(native.rows, Some(0.0));
        assert_eq!(native.index_bytes.map(Counter::get), Some(0));
        assert_eq!(native.toast_bytes, None);
        assert!(decode_hypertable(&Row(&fields[..fields.len() - 1])).is_err());
    }
}
