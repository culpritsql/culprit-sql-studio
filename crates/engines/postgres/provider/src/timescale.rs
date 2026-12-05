//! TimescaleDB's public information/size APIs. A hypertable is a logical object: PostgreSQL's empty parent heap is
//! neither its row count nor its physical size. Managed chunks remain linked to their owner; internal compressed and
//! continuous-aggregate materialization tables never receive application schema/index advice.

use crate::read::QueryRead;
use crate::{probe::Probe, rows::Row};
use culprit_core::coverage::CoverageExt as _;
use culprit_core::signals::{HypertableChunk, HypertableStorage};
use culprit_core::{Coverage, SnapshotDraft as Snapshot, TableStorage};
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::Counter;
use culprit_postgres_knowledge::timescale::{
    Chunk, ExtensionRead, Hypertable, IndexSize, chunks_sql, hypertable_sizes, hypertables_sql, indexes_sql,
    managed_schema,
};

const ROW_LIMIT: usize = culprit_core::limits::MAX_RESULT_ROWS - 1;

async fn read_extension<T>(
    reader: &mut impl QueryRead,
    sql: &str,
    decode: fn(&Row) -> culprit_core::Result<T>,
    coverage: &mut Coverage,
    source: &culprit_core::Source,
) -> ExtensionRead<T> {
    let result = reader.query(sql, ROW_LIMIT + 1).await.and_then(|rows| {
        if rows.len() > ROW_LIMIT {
            return Err(culprit_core::telemetry::CollectionStop::RowLimit.error());
        }
        rows.iter().map(decode).collect::<culprit_core::Result<Vec<_>>>()
    });
    match result {
        Ok(rows) => {
            coverage.completed(source, rows.len());
            ExtensionRead::Complete(rows)
        }
        Err(error) => {
            coverage.source_failed(source, &error);
            if error.code == culprit_core::ErrorCode::PermissionDenied {
                ExtensionRead::Denied
            } else {
                ExtensionRead::Partial(Vec::new())
            }
        }
    }
}

pub async fn collect(client: &mut impl QueryRead, probe: &Probe, snapshot: &mut Snapshot) {
    let Some(schema) = probe.timescale_schema.as_deref() else { return };
    let mut coverage = Coverage::default();
    let limit = (ROW_LIMIT + 1) as u32;
    let hypertables = read_extension(
        client,
        &hypertables_sql(schema, limit),
        hypertable,
        &mut coverage,
        &culprit_postgres_knowledge::PostgresRead::Hypertables.source(),
    )
    .await;
    let Some(sizes) = hypertable_sizes(&hypertables) else {
        if hypertables.complete().is_some() {
            let error = culprit_pgwire_host::helpers::invalid();
            coverage.source_failed(&culprit_postgres_knowledge::PostgresRead::Hypertables.source(), &error);
        }
        // Empty-parent counters must not become positive evidence when the extension's real catalog is unavailable.
        unresolved_catalog(snapshot);
        if let Some(workload) = &mut snapshot.workload {
            for plan in workload.queries.iter_mut().filter_map(|q| q.plan.as_mut()) {
                fn unresolved(node: &mut culprit_core::PlanNode) {
                    node.facts_mut().table_kind = Some("timescale-unresolved".into());
                    for child in &mut node.children {
                        unresolved(child);
                    }
                }
                plan.edit_portable(|plan| {
                    unresolved(&mut plan.root);
                    Ok(())
                })
                .expect("qualifying tables preserves the plan shape");
            }
        }
        strip_managed(snapshot);
        coverage.append_to(snapshot);
        return;
    };
    apply_hypertables(snapshot, &sizes);
    let chunks = read_extension(
        client,
        &chunks_sql(schema, limit),
        chunk,
        &mut coverage,
        &culprit_postgres_knowledge::PostgresRead::Chunks.source(),
    )
    .await;
    let roots: BTreeSet<_> = sizes.keys().copied().collect();
    if let Some(chunks) = chunks.complete() {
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
        for table in &mut snapshot.tables {
            if let Some(hypertable) = table.storage.as_mut().and_then(|s| s.hypertable.as_mut()) {
                hypertable.chunk_details = Some(
                    by_owner
                        .remove(&(table.schema.clone(), table.name.clone()))
                        .unwrap_or_default()
                        .into_values()
                        .collect(),
                );
            }
        }
    }
    // pg_stat_user_indexes counts physical chunk indexes, not the logical parent index. Do not grade the parent's
    // empty counters as unused, or advise users to drop extension-managed indexes individually.
    snapshot.indexes.retain(|i| !managed_schema(&i.schema));
    for index in &mut snapshot.indexes {
        if roots.contains(&(index.schema.as_str(), index.table.as_str())) {
            index.reads = None;
            index.scans = None;
            index.writes = None;
            index.last_read = None;
            index.size_bytes = None;
        }
    }
    let indexes = read_extension(
        client,
        &indexes_sql(schema, limit),
        index_size,
        &mut coverage,
        &culprit_postgres_knowledge::PostgresRead::HypertableIndexes.source(),
    )
    .await;
    if let Some(indexes) = indexes.complete() {
        for row in indexes {
            if let Some(index) = snapshot
                .indexes
                .iter_mut()
                .find(|i| i.schema == row.schema_name && i.table == row.table_name && i.name == row.indexname)
            {
                index.size_bytes = bytes(row.bytes);
            }
        }
    }
    strip_managed(snapshot);
    for stat in &mut snapshot.statistics {
        if let Some(table) = snapshot.tables.iter().find(|t| t.schema == stat.schema && t.name == stat.table) {
            stat.rows = table.rows;
            stat.modifications = table.modifications_since_analyze;
            stat.last_updated = table.last_analyze.clone();
        }
    }
    coverage.note("timescale-indexes", culprit_core::message!("provider.postgres.coverage.hypertable_indexes"));
    coverage.append_to(snapshot);
}

fn strip_managed(snapshot: &mut Snapshot) {
    snapshot.tables.retain(|t| !managed_schema(&t.schema));
    snapshot.indexes.retain(|i| !managed_schema(&i.schema));
    snapshot.columns.retain(|c| !managed_schema(&c.schema));
    snapshot.foreign_keys.retain(|f| !managed_schema(&f.schema));
    snapshot.statistics.retain(|s| !managed_schema(&s.schema));
    snapshot.constraints.retain(|c| !managed_schema(&c.schema));
    // The database-wide freeze age still covers chunk heaps. Do not issue maintenance advice on managed chunks.
    let kept: Vec<_> = culprit_core::facts::postgres::multixacts(snapshot)
        .filter(|age| age.subject == snapshot.server.database || !age.subject.starts_with("_timescaledb_"))
        .cloned()
        .collect();
    culprit_core::facts::postgres::set_multixacts(snapshot, kept);
}

fn unresolved_catalog(snapshot: &mut Snapshot) {
    for table in &mut snapshot.tables {
        table.kind = Some("timescale-unresolved".into());
        clear_parent_counters(table);
        table.rows = None;
        table.total_bytes = None;
        table.data_bytes = None;
        table.index_bytes = None;
        table.storage = None;
    }
    for index in &mut snapshot.indexes {
        index.reads = None;
        index.scans = None;
        index.writes = None;
        index.last_read = None;
        index.size_bytes = None;
    }
    for stat in &mut snapshot.statistics {
        stat.rows = None;
        stat.modifications = None;
        stat.last_updated = None;
    }
}

fn clear_parent_counters(table: &mut culprit_core::TableStat) {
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

fn counter(row: &Row, alias: &str) -> culprit_core::Result<Option<Counter>> {
    row.value(alias).ok_or_else(culprit_pgwire_host::helpers::invalid)?.map(Counter::parse).transpose()
}

fn rows(row: &Row) -> culprit_core::Result<Option<f64>> {
    row.value("rows")
        .ok_or_else(culprit_pgwire_host::helpers::invalid)?
        .map(|value| {
            value
                .parse::<f64>()
                .ok()
                .filter(|value| value.is_finite() && *value >= 0.0)
                .ok_or_else(culprit_pgwire_host::helpers::invalid)
        })
        .transpose()
}

fn hypertable(row: &Row) -> culprit_core::Result<Hypertable> {
    use culprit_pgwire_host::helpers::{flag, text};
    Ok(Hypertable {
        schema_name: text(row, "schema_name")?,
        table_name: text(row, "table_name")?,
        rows: rows(row)?,
        num_chunks: counter(row, "num_chunks")?,
        compressed_chunks: counter(row, "compressed_chunks")?,
        dimensions: row
            .value("dimensions")
            .ok_or_else(culprit_pgwire_host::helpers::invalid)?
            .map(|value| value.split(culprit_pgwire::rows::LIST_SEPARATOR).map(str::to_owned).collect())
            .unwrap_or_default(),
        compression_enabled: flag(row, "compression_enabled")?,
        table_bytes: counter(row, "table_bytes")?,
        index_bytes: counter(row, "index_bytes")?,
        toast_bytes: counter(row, "toast_bytes")?,
        total_bytes: counter(row, "total_bytes")?,
    })
}

fn chunk(row: &Row) -> culprit_core::Result<Chunk> {
    use culprit_pgwire_host::helpers::{flag, text};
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

fn index_size(row: &Row) -> culprit_core::Result<IndexSize> {
    use culprit_pgwire_host::helpers::text;
    Ok(IndexSize {
        schema_name: text(row, "schema_name")?,
        table_name: text(row, "table_name")?,
        indexname: text(row, "indexname")?,
        bytes: counter(row, "bytes")?,
    })
}

fn bytes(value: Option<Counter>) -> Option<f64> {
    value.map(|count| count.get() as f64)
}

fn apply_hypertables(snapshot: &mut Snapshot, rows: &BTreeMap<(&str, &str), Hypertable>) {
    for table in &mut snapshot.tables {
        let Some(row) = rows.get(&(table.schema.as_str(), table.name.as_str())) else { continue };
        table.kind = Some("hypertable".into());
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
        table.storage.get_or_insert_with(TableStorage::default).hypertable = Some(hypertable);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources;
    use culprit_core::engine_ids;

    #[tokio::test]
    #[ignore = "requires dev/timescale and CULPRIT_TIMESCALE_TEST_PORT"]
    async fn live_disappeared_relations_leave_measurements_unknown_and_collection_succeeds() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        use culprit_core::{ConnectionSpec, Provider, SnapshotOptions};
        let spec = ConnectionSpec {
            engine: Some(engine_ids::POSTGRES),
            host: "127.0.0.1".into(),
            port: Some(std::env::var("CULPRIT_TIMESCALE_TEST_PORT").unwrap().parse().unwrap()),
            user: Some("postgres".into()),
            password: Some(
                std::env::var("CULPRIT_TIMESCALE_TEST_PASSWORD").unwrap_or_else(|_| "culprit".into()).into(),
            ),
            database: Some("culprit_timescale".into()),
            ..Default::default()
        };
        let provider = crate::PostgresProvider::new(&spec).unwrap();
        let client = provider.connector.connect_unsettled_for_test(crate::connect::COLLECTOR).await.unwrap();
        let probe = crate::probe::probe(&mut &client, &spec.host, provider.connector.owner()).await.unwrap();
        let api = roster
            .require(&engine_ids::POSTGRES)
            .unwrap()
            .spec()
            .dialect()
            .quote(probe.timescale_schema.as_deref().unwrap());
        let row = crate::rows::query_one(&client, &format!(
            "SELECT {api}.approximate_row_count(to_regclass('public.culprit_absent_relation')) AS rows,
                    {api}.hypertable_index_size(to_regclass('public.culprit_absent_relation')) AS bytes,
                    (SELECT count(*) FROM {api}.hypertable_detailed_size(to_regclass('public.culprit_absent_relation'))) AS roots,
                    (SELECT count(*) FROM {api}.chunks_detailed_size(to_regclass('public.culprit_absent_relation'))) AS chunks"
        )).await.unwrap().unwrap();
        assert!(row.number("rows").is_none() && row.number("bytes").is_none());
        assert_eq!(row.number("roots"), Some(0.0));
        assert_eq!(row.number("chunks"), Some(0.0));
        let snapshot = provider
            .acquire("timescale-collection-test", &SnapshotOptions::default())
            .await
            .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
            .unwrap();
        assert!(snapshot.tables.iter().any(|t| t.storage.as_ref().is_some_and(|s| s.hypertable.is_some())));
        for source in [sources::HYPERTABLES, sources::CHUNKS, sources::HYPERTABLE_INDEXES] {
            assert!(snapshot.source_problem(&[source.name]).is_none(), "{}", source.name);
        }
    }

    fn snapshot() -> Snapshot {
        serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap()
    }

    fn metadata(snapshot: &Snapshot, bytes: Option<u64>) -> Hypertable {
        let table = &snapshot.tables[0];
        Hypertable {
            schema_name: table.schema.clone(),
            table_name: table.name.clone(),
            rows: Some(120000.0),
            table_bytes: bytes.map(Counter::new),
            toast_bytes: Some(Counter::new(10)),
            index_bytes: Some(Counter::new(20)),
            total_bytes: bytes.map(|value| Counter::new(value + 30)),
            num_chunks: Some(Counter::new(14)),
            compressed_chunks: Some(Counter::new(7)),
            dimensions: vec!["observed_at".into()],
            compression_enabled: true,
        }
    }

    fn apply_complete(snapshot: &mut Snapshot, rows: Vec<Hypertable>) {
        let read = ExtensionRead::Complete(rows);
        apply_hypertables(snapshot, &hypertable_sizes(&read).unwrap());
    }

    #[test]
    fn logical_storage_replaces_parent_heap_counters_without_changing_other_tables() {
        let mut snapshot = snapshot();
        snapshot.tables[0].storage =
            Some(TableStorage { options: vec!["trigger=audit:INSERT".into()], ..Default::default() });
        let other = serde_json::to_value(&snapshot.tables[1]).unwrap();
        let metadata = metadata(&snapshot, Some(1000));
        apply_complete(&mut snapshot, vec![metadata]);
        let table = &snapshot.tables[0];
        assert_eq!(table.rows, Some(120000.0));
        assert_eq!(table.total_bytes, Some(1030.0));
        assert_eq!(table.kind.as_deref(), Some("hypertable"));
        assert_eq!(table.storage.as_ref().unwrap().hypertable.as_ref().unwrap().compressed_chunks, Some(7));
        assert_eq!(table.storage.as_ref().unwrap().options, vec!["trigger=audit:INSERT"]);
        assert!(table.dead_rows.is_none() && table.xid_age.is_none() && table.seq_scans.is_none());
        assert!(table.modifications_since_analyze.is_none() && table.inserts.is_none());
        assert_eq!(serde_json::to_value(&snapshot.tables[1]).unwrap(), other);
    }

    #[test]
    fn node_sizes_are_additive_but_repeated_row_estimates_are_not() {
        let mut snapshot = snapshot();
        let a = metadata(&snapshot, Some(1000));
        let b = metadata(&snapshot, Some(2000));
        apply_complete(&mut snapshot, vec![a, b]);
        assert_eq!(snapshot.tables[0].rows, Some(120000.0));
        assert_eq!(snapshot.tables[0].total_bytes, Some(3060.0));
        let missing = metadata(&snapshot, None);
        apply_complete(&mut snapshot, vec![missing]);
        assert!(snapshot.tables[0].total_bytes.is_none());
    }

    #[test]
    fn unavailable_native_catalog_never_grades_empty_parent_counters() {
        let mut snapshot = snapshot();
        unresolved_catalog(&mut snapshot);
        assert!(snapshot.tables.iter().all(|t| t.rows.is_none()
            && t.seq_scans.is_none()
            && t.inserts.is_none()
            && t.last_analyze.is_none()
            && t.total_bytes.is_none()));
        assert!(snapshot.indexes.iter().all(|i| i.reads.is_none() && i.last_read.is_none() && i.size_bytes.is_none()));
        assert!(
            snapshot
                .statistics
                .iter()
                .all(|s| s.rows.is_none() && s.modifications.is_none() && s.last_updated.is_none())
        );
    }
}
