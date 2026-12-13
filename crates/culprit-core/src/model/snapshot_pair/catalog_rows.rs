use super::{BTreeMap, IndexNative, ResourceMeasurement, TableNative, catalog};
use culprit_model::resources as portable_resources;

pub(super) fn split_tables(rows: Vec<crate::TableStat>) -> (Vec<catalog::TableStat>, BTreeMap<usize, TableNative>) {
    let mut native = BTreeMap::new();
    let portable = rows
        .into_iter()
        .enumerate()
        .map(|(i, mut row)| {
            let hypertable = row.storage.as_mut().and_then(|storage| storage.hypertable.take());
            let docdb = row.storage.as_mut().and_then(|storage| storage.docdb.take());
            if row.mssql.is_some() || hypertable.is_some() || docdb.is_some() {
                native.insert(
                    i,
                    TableNative {
                        schema: row.schema.clone(),
                        name: row.name.clone(),
                        mssql: row.mssql.take(),
                        hypertable,
                        docdb,
                    },
                );
            }
            catalog::TableStat {
                schema: row.schema,
                name: row.name,
                rows: row.rows,
                total_bytes: row.total_bytes,
                data_bytes: row.data_bytes,
                index_bytes: row.index_bytes,
                has_primary_key: row.has_primary_key,
                is_heap: row.is_heap,
                seq_scans: row.seq_scans,
                seq_rows_read: row.seq_rows_read,
                index_scans: row.index_scans,
                inserts: row.inserts,
                updates: row.updates,
                deletes: row.deletes,
                dead_rows: row.dead_rows,
                modifications_since_analyze: row.modifications_since_analyze,
                last_vacuum: row.last_vacuum,
                last_analyze: row.last_analyze,
                forwarded_records: row.forwarded_records,
                xid_age: row.xid_age,
                forwarded_fetches: row.forwarded_fetches,
                storage: row.storage.map(portable_storage),
                in_row_bytes: row.in_row_bytes,
                lob_bytes: row.lob_bytes,
                overflow_bytes: row.overflow_bytes,
                partition_of: row.partition_of,
                counters_since: row.counters_since,
                kind: row.kind,
                definition: row.definition,
            }
        })
        .collect();
    (portable, native)
}

pub(super) fn join_tables(
    rows: Vec<catalog::TableStat>,
    mut facts: BTreeMap<usize, TableNative>,
) -> Vec<crate::TableStat> {
    rows.into_iter().enumerate().map(|(i, row)| join_table(row, facts.remove(&i))).collect()
}

impl From<catalog::TableStat> for crate::TableStat {
    fn from(row: catalog::TableStat) -> Self {
        join_table(row, None)
    }
}

fn join_table(row: catalog::TableStat, mut native: Option<TableNative>) -> crate::TableStat {
    crate::TableStat {
        schema: row.schema,
        name: row.name,
        rows: row.rows,
        total_bytes: row.total_bytes,
        data_bytes: row.data_bytes,
        index_bytes: row.index_bytes,
        has_primary_key: row.has_primary_key,
        is_heap: row.is_heap,
        seq_scans: row.seq_scans,
        seq_rows_read: row.seq_rows_read,
        index_scans: row.index_scans,
        inserts: row.inserts,
        updates: row.updates,
        deletes: row.deletes,
        dead_rows: row.dead_rows,
        modifications_since_analyze: row.modifications_since_analyze,
        last_vacuum: row.last_vacuum,
        last_analyze: row.last_analyze,
        forwarded_records: row.forwarded_records,
        xid_age: row.xid_age,
        forwarded_fetches: row.forwarded_fetches,
        storage: row.storage.map(|storage| composed_storage(storage, native.as_mut())),
        mssql: native.and_then(|facts| facts.mssql),
        in_row_bytes: row.in_row_bytes,
        lob_bytes: row.lob_bytes,
        overflow_bytes: row.overflow_bytes,
        partition_of: row.partition_of,
        counters_since: row.counters_since,
        kind: row.kind,
        definition: row.definition,
    }
}

fn portable_storage(row: crate::TableStorage) -> catalog::TableStorage {
    catalog::TableStorage {
        hot_updates: row.hot_updates,
        new_page_updates: row.new_page_updates,
        fillfactor: row.fillfactor,
        bloat_bytes: row.bloat_bytes,
        counter_hours: row.counter_hours,
        planner_rows: row.planner_rows,
        options: row.options,
        partition_expiry: row.partition_expiry,
    }
}

fn composed_storage(row: catalog::TableStorage, mut native: Option<&mut TableNative>) -> crate::TableStorage {
    crate::TableStorage {
        hot_updates: row.hot_updates,
        new_page_updates: row.new_page_updates,
        fillfactor: row.fillfactor,
        bloat_bytes: row.bloat_bytes,
        counter_hours: row.counter_hours,
        planner_rows: row.planner_rows,
        options: row.options,
        partition_expiry: row.partition_expiry,
        hypertable: native.as_deref_mut().and_then(|facts| facts.hypertable.take()),
        docdb: native.and_then(|facts| facts.docdb.take()),
    }
}

pub(super) fn split_indexes(rows: Vec<crate::IndexStat>) -> (Vec<catalog::IndexStat>, BTreeMap<usize, IndexNative>) {
    let mut native = BTreeMap::new();
    let portable = rows
        .into_iter()
        .enumerate()
        .map(|(i, mut row)| {
            if row.mssql.is_some() || row.contention.is_some() || row.docdb.is_some() {
                native.insert(
                    i,
                    IndexNative {
                        schema: row.schema.clone(),
                        table: row.table.clone(),
                        name: row.name.clone(),
                        mssql: row.mssql.take(),
                        contention: row.contention.take(),
                        docdb: row.docdb.take(),
                    },
                );
            }
            row.into()
        })
        .collect();
    (portable, native)
}

impl From<crate::IndexStat> for catalog::IndexStat {
    fn from(row: crate::IndexStat) -> Self {
        Self {
            schema: row.schema,
            table: row.table,
            name: row.name,
            kind: row.kind,
            columns: row.columns,
            include: row.include,
            filter: row.filter,
            is_unique: row.is_unique,
            is_primary_key: row.is_primary_key,
            is_clustered: row.is_clustered,
            is_disabled: row.is_disabled,
            state: row.state,
            maintained: row.maintained,
            has_statistics: row.has_statistics,
            size_bytes: row.size_bytes,
            reads: row.reads,
            writes: row.writes,
            seeks: row.seeks,
            scans: row.scans,
            lookups: row.lookups,
            last_read: row.last_read,
            definition: row.definition,
            created_at_latest: row.created_at_latest,
            partition_of: row.partition_of,
            opclasses: row.opclasses,
            counters_since: row.counters_since,
            filter_facts: row.filter_facts,
        }
    }
}

pub(super) fn join_indexes(
    rows: Vec<catalog::IndexStat>,
    mut facts: BTreeMap<usize, IndexNative>,
) -> Vec<crate::IndexStat> {
    rows.into_iter().enumerate().map(|(i, row)| join_index(row, facts.remove(&i))).collect()
}

impl From<catalog::IndexStat> for crate::IndexStat {
    fn from(row: catalog::IndexStat) -> Self {
        join_index(row, None)
    }
}

fn join_index(row: catalog::IndexStat, mut native: Option<IndexNative>) -> crate::IndexStat {
    crate::IndexStat {
        mssql: native.as_mut().and_then(|facts| facts.mssql.take()),
        schema: row.schema,
        table: row.table,
        name: row.name,
        kind: row.kind,
        columns: row.columns,
        include: row.include,
        filter: row.filter,
        is_unique: row.is_unique,
        is_primary_key: row.is_primary_key,
        is_clustered: row.is_clustered,
        is_disabled: row.is_disabled,
        state: row.state,
        maintained: row.maintained,
        has_statistics: row.has_statistics,
        size_bytes: row.size_bytes,
        reads: row.reads,
        writes: row.writes,
        seeks: row.seeks,
        scans: row.scans,
        lookups: row.lookups,
        last_read: row.last_read,
        definition: row.definition,
        contention: native.as_mut().and_then(|facts| facts.contention.take()),
        created_at_latest: row.created_at_latest,
        partition_of: row.partition_of,
        opclasses: row.opclasses,
        counters_since: row.counters_since,
        filter_facts: row.filter_facts,
        docdb: native.as_mut().and_then(|facts| facts.docdb.take()),
    }
}

pub(super) fn split_resources(
    rows: Vec<crate::ResourceSample>,
) -> (Vec<portable_resources::ResourceSample>, BTreeMap<usize, Box<ResourceMeasurement>>) {
    let mut native = BTreeMap::new();
    let portable = rows
        .into_iter()
        .enumerate()
        .map(|(i, row)| {
            if let Some(measurement) = row.measurement {
                native.insert(i, measurement);
            }
            portable_resources::ResourceSample {
                data_io_accounting: row.data_io_accounting,
                at: row.at,
                cpu_pct: row.cpu_pct,
                data_io_pct: row.data_io_pct,
                log_write_pct: row.log_write_pct,
                memory_pct: row.memory_pct,
                workers_pct: row.workers_pct,
            }
        })
        .collect();
    (portable, native)
}

fn composed_resource(
    row: portable_resources::ResourceSample,
    measurement: Option<Box<ResourceMeasurement>>,
) -> crate::ResourceSample {
    crate::ResourceSample {
        measurement,
        data_io_accounting: row.data_io_accounting,
        at: row.at,
        cpu_pct: row.cpu_pct,
        data_io_pct: row.data_io_pct,
        log_write_pct: row.log_write_pct,
        memory_pct: row.memory_pct,
        workers_pct: row.workers_pct,
    }
}

pub(super) fn join_resources(
    rows: Vec<portable_resources::ResourceSample>,
    mut native: BTreeMap<usize, Box<ResourceMeasurement>>,
) -> Vec<crate::ResourceSample> {
    rows.into_iter().enumerate().map(|(i, row)| composed_resource(row, native.remove(&i))).collect()
}

pub(super) fn matches_resource(row: &portable_resources::ResourceSample, native: &ResourceMeasurement) -> bool {
    composed_resource(row.clone(), Some(Box::new(native.clone()))).has_consistent_measurement()
}

pub(super) fn portable_count(row: crate::CountBaseline) -> portable_resources::CountBaseline {
    portable_resources::CountBaseline {
        taken_at: row.taken_at,
        count: row.count,
        restarted: row.restarted,
        reference: row.reference,
        measurement: row.measurement,
    }
}

impl From<portable_resources::CountBaseline> for crate::CountBaseline {
    fn from(row: portable_resources::CountBaseline) -> Self {
        Self {
            taken_at: row.taken_at,
            count: row.count,
            restarted: row.restarted,
            reference: row.reference,
            measurement: row.measurement,
        }
    }
}

pub(super) fn portable_size(row: crate::SizeBaseline) -> portable_resources::SizeBaseline {
    portable_resources::SizeBaseline { taken_at: row.taken_at, tables: row.tables, reference: row.reference }
}

pub(super) fn composed_size(row: portable_resources::SizeBaseline) -> crate::SizeBaseline {
    crate::SizeBaseline { taken_at: row.taken_at, tables: row.tables, reference: row.reference }
}
