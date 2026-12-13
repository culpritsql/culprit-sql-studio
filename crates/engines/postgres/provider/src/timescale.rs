//! TimescaleDB's public information/size APIs. A hypertable is a logical object: PostgreSQL's empty parent heap is
//! neither its row count nor its physical size. Managed chunks remain linked to their owner; internal compressed and
//! continuous-aggregate materialization tables never receive application schema/index advice.

use crate::read::QueryRead;
use crate::{probe::Probe, rows::Row};
use culprit_model::Coverage;
use culprit_postgres_knowledge::scan::PostgresWorkload as Workload;
use culprit_postgres_knowledge::scan::{ScanCatalog, ScanOperations};

#[cfg(test)]
use culprit_model::Counter;
use culprit_postgres_knowledge::timescale::{
    ExtensionRead, apply_hypertables, apply_index_sizes, assign_chunk_storage, chunks_sql, decode_chunk,
    decode_hypertable, decode_index_size, hypertable_sizes, hypertables_sql, indexes_sql, qualify_index_usage,
    retain_application_catalog, unresolved_catalog,
};

const ROW_LIMIT: usize = culprit_model::limits::MAX_RESULT_ROWS - 1;

async fn read_extension<T>(
    reader: &mut impl QueryRead,
    sql: &str,
    decode: fn(&Row) -> culprit_model::Result<T>,
    coverage: &mut Coverage,
    source: &culprit_model::Source,
) -> ExtensionRead<T> {
    let result = reader.query(sql, ROW_LIMIT + 1).await.and_then(|rows| {
        if rows.len() > ROW_LIMIT {
            return Err(culprit_protocol::CollectionStop::RowLimit.error());
        }
        rows.iter().map(decode).collect::<culprit_model::Result<Vec<_>>>()
    });
    match result {
        Ok(rows) => {
            coverage.completed(source, rows.len());
            ExtensionRead::Complete(rows)
        }
        Err(error) => {
            coverage.source_failed(source, &error);
            if error.code == culprit_model::ErrorCode::PermissionDenied {
                ExtensionRead::Denied
            } else {
                ExtensionRead::Partial(Vec::new())
            }
        }
    }
}

pub async fn collect(
    client: &mut impl QueryRead,
    probe: &Probe,
    catalog: &mut ScanCatalog,
    operations: &mut ScanOperations,
    workload: &mut Option<Workload>,
) -> Coverage {
    let mut coverage = Coverage::default();
    let Some(schema) = probe.timescale_schema.as_deref() else { return coverage };
    let limit = (ROW_LIMIT + 1) as u32;
    let hypertables_query = match hypertables_sql(schema, limit) {
        Ok(sql) => sql,
        Err(error) => {
            coverage.source_failed(&culprit_postgres_knowledge::PostgresRead::Hypertables.source(), &error);
            unresolved_catalog(catalog);
            retain_application_catalog(catalog, operations, &probe.database);
            return coverage;
        }
    };
    let hypertables = read_extension(
        client,
        &hypertables_query,
        decode_hypertable,
        &mut coverage,
        &culprit_postgres_knowledge::PostgresRead::Hypertables.source(),
    )
    .await;
    let Some(sizes) = hypertable_sizes(&hypertables) else {
        if hypertables.complete().is_some() {
            let error = culprit_postgres_knowledge::family::row_helpers::invalid();
            coverage.source_failed(&culprit_postgres_knowledge::PostgresRead::Hypertables.source(), &error);
        }
        // Empty-parent counters must not become positive evidence when the extension's real catalog is unavailable.
        unresolved_catalog(catalog);
        if let Some(workload) = workload {
            for plan in workload.queries.iter_mut().filter_map(|q| q.plan.as_mut()) {
                fn unresolved(node: &mut culprit_model::plan::PlanNode) {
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
        retain_application_catalog(catalog, operations, &probe.database);
        return coverage;
    };
    apply_hypertables(catalog, &sizes);
    match chunks_sql(schema, limit) {
        Ok(sql) => {
            let chunks = read_extension(
                client,
                &sql,
                decode_chunk,
                &mut coverage,
                &culprit_postgres_knowledge::PostgresRead::Chunks.source(),
            )
            .await;
            if let Some(chunks) = chunks.complete() {
                assign_chunk_storage(catalog, chunks);
            }
        }
        Err(error) => coverage.source_failed(&culprit_postgres_knowledge::PostgresRead::Chunks.source(), &error),
    }
    qualify_index_usage(catalog, &sizes);
    match indexes_sql(schema, limit) {
        Ok(sql) => {
            let indexes = read_extension(
                client,
                &sql,
                decode_index_size,
                &mut coverage,
                &culprit_postgres_knowledge::PostgresRead::HypertableIndexes.source(),
            )
            .await;
            if let Some(indexes) = indexes.complete() {
                apply_index_sizes(catalog, indexes);
            }
        }
        Err(error) => {
            coverage.source_failed(&culprit_postgres_knowledge::PostgresRead::HypertableIndexes.source(), &error)
        }
    }
    retain_application_catalog(catalog, operations, &probe.database);
    culprit_postgres_knowledge::timescale::update_catalog_statistics(catalog);
    coverage.note("timescale-indexes", culprit_model::message!("provider.postgres.coverage.hypertable_indexes"));
    coverage
}

#[cfg(test)]
mod tests {
    use super::*;

    use culprit_postgres_knowledge::timescale::Hypertable;

    fn catalog() -> ScanCatalog {
        #[derive(serde::Deserialize)]
        struct CatalogFixture {
            tables: Vec<culprit_model::catalog::TableStat>,
            indexes: Vec<culprit_model::catalog::IndexStat>,
        }
        let CatalogFixture { tables, indexes } =
            serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        ScanCatalog { tables, indexes, ..Default::default() }
    }
    fn metadata(snapshot: &ScanCatalog, bytes: Option<u64>) -> Hypertable {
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

    fn apply_complete(snapshot: &mut ScanCatalog, rows: Vec<Hypertable>) {
        let read = ExtensionRead::Complete(rows);
        apply_hypertables(snapshot, &hypertable_sizes(&read).unwrap());
    }

    #[test]
    fn logical_storage_replaces_parent_heap_counters_without_changing_other_tables() {
        let mut snapshot = catalog();
        snapshot.tables[0].storage = Some(culprit_model::catalog::TableStorage {
            options: vec!["trigger=audit:INSERT".into()],
            ..Default::default()
        });
        let other = serde_json::to_value(&snapshot.tables[1]).unwrap();
        let metadata = metadata(&snapshot, Some(1000));
        apply_complete(&mut snapshot, vec![metadata]);
        let table = &snapshot.tables[0];
        assert_eq!(table.rows, Some(120000.0));
        assert_eq!(table.total_bytes, Some(1030.0));
        assert_eq!(table.kind.as_deref(), Some("hypertable"));
        assert_eq!(snapshot.hypertables[&(table.schema.clone(), table.name.clone())].compressed_chunks, Some(7));
        assert_eq!(table.storage.as_ref().unwrap().options, vec!["trigger=audit:INSERT"]);
        assert!(table.dead_rows.is_none() && table.xid_age.is_none() && table.seq_scans.is_none());
        assert!(table.modifications_since_analyze.is_none() && table.inserts.is_none());
        assert_eq!(serde_json::to_value(&snapshot.tables[1]).unwrap(), other);
    }

    #[test]
    fn node_sizes_are_additive_but_repeated_row_estimates_are_not() {
        let mut snapshot = catalog();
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
        let mut snapshot = catalog();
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
