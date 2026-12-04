//! Extension catalog reads. A logical hypertable is not the physical parent heap.

use std::collections::BTreeMap;

use culprit_model::{Counter, SourceState};

pub mod jobs;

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

pub fn hypertables_sql(extension_schema: &str, limit: u32) -> String {
    let api = culprit_postgres_portable::PROFILE.grammar().quote_strict(extension_schema);
    let limit = crate::bounded_rows(limit);
    format!(
        "SELECT h.hypertable_schema AS schema_name, h.hypertable_name AS table_name,
                h.num_chunks, h.compression_enabled,
                (SELECT count(*) FROM timescaledb_information.chunks c
                  WHERE c.hypertable_schema = h.hypertable_schema AND c.hypertable_name = h.hypertable_name
                    AND c.is_compressed) AS compressed_chunks,
                (SELECT string_agg(d.column_name, chr(31) ORDER BY d.dimension_number)
                   FROM timescaledb_information.dimensions d
                  WHERE d.hypertable_schema = h.hypertable_schema AND d.hypertable_name = h.hypertable_name) AS dimensions,
                {api}.approximate_row_count(to_regclass(format('%I.%I', h.hypertable_schema, h.hypertable_name))) AS rows,
                sizes.table_bytes, sizes.index_bytes, sizes.toast_bytes, sizes.total_bytes
           FROM timescaledb_information.hypertables h
           LEFT JOIN LATERAL {api}.hypertable_detailed_size(to_regclass(format('%I.%I', h.hypertable_schema, h.hypertable_name))) sizes ON true
          WHERE h.hypertable_schema !~ '^_timescaledb_' LIMIT {limit}"
    )
}

pub fn chunks_sql(extension_schema: &str, limit: u32) -> String {
    let api = culprit_postgres_portable::PROFILE.grammar().quote_strict(extension_schema);
    let limit = crate::bounded_rows(limit);
    format!(
        "SELECT h.hypertable_schema, h.hypertable_name, sizes.chunk_schema, sizes.chunk_name,
                c.is_compressed, sizes.table_bytes, sizes.index_bytes, sizes.toast_bytes, sizes.total_bytes,
                {api}.approximate_row_count(to_regclass(format('%I.%I', sizes.chunk_schema, sizes.chunk_name))) AS rows
           FROM timescaledb_information.hypertables h
           CROSS JOIN LATERAL {api}.chunks_detailed_size(to_regclass(format('%I.%I', h.hypertable_schema, h.hypertable_name))) sizes
           JOIN timescaledb_information.chunks c ON c.chunk_schema = sizes.chunk_schema AND c.chunk_name = sizes.chunk_name
          WHERE h.hypertable_schema !~ '^_timescaledb_' LIMIT {limit}"
    )
}

pub fn indexes_sql(extension_schema: &str, limit: u32) -> String {
    let api = culprit_postgres_portable::PROFILE.grammar().quote_strict(extension_schema);
    let limit = crate::bounded_rows(limit);
    format!(
        "SELECT h.hypertable_schema AS schema_name, h.hypertable_name AS table_name, i.indexname,
                {api}.hypertable_index_size(to_regclass(format('%I.%I', i.schemaname, i.indexname))) AS bytes
           FROM timescaledb_information.hypertables h
           JOIN pg_indexes i ON i.schemaname = h.hypertable_schema AND i.tablename = h.hypertable_name
          WHERE h.hypertable_schema !~ '^_timescaledb_' LIMIT {limit}"
    )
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
