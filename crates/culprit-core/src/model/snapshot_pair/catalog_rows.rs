use super::{BTreeMap, IndexNative, ResourceMeasurement, TableNative};
use culprit_model::{catalog, resources as portable_resources};

pub(super) fn split_tables(rows: Vec<crate::TableStat>) -> (Vec<catalog::TableStat>, BTreeMap<usize, TableNative>) {
    let mut native = BTreeMap::new();
    let portable = rows
        .into_iter()
        .enumerate()
        .map(|(i, row)| {
            let mut hypertable = None;
            let mut docdb = None;
            let base = row.base.map_storage(|storage| {
                hypertable = storage.hypertable;
                docdb = storage.docdb;
                storage.base
            });
            if row.mssql.is_some() || hypertable.is_some() || docdb.is_some() {
                native.insert(
                    i,
                    TableNative {
                        schema: base.schema.clone(),
                        name: base.name.clone(),
                        mssql: row.mssql,
                        hypertable,
                        docdb,
                    },
                );
            }
            base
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
        base: row.map_storage(|base| crate::TableStorage {
            base,
            hypertable: native.as_mut().and_then(|facts| facts.hypertable.take()),
            docdb: native.as_mut().and_then(|facts| facts.docdb.take()),
        }),
        mssql: native.and_then(|facts| facts.mssql),
    }
}

pub(super) fn split_indexes(rows: Vec<crate::IndexStat>) -> (Vec<catalog::IndexStat>, BTreeMap<usize, IndexNative>) {
    let mut native = BTreeMap::new();
    let portable = rows
        .into_iter()
        .enumerate()
        .map(|(i, row)| {
            if row.mssql.is_some() || row.contention.is_some() || row.docdb.is_some() {
                native.insert(
                    i,
                    IndexNative {
                        schema: row.schema.clone(),
                        table: row.table.clone(),
                        name: row.name.clone(),
                        mssql: row.mssql,
                        contention: row.contention,
                        docdb: row.docdb,
                    },
                );
            }
            row.base
        })
        .collect();
    (portable, native)
}

impl From<crate::IndexStat> for catalog::IndexStat {
    fn from(index: crate::IndexStat) -> Self {
        index.base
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

fn join_index(base: catalog::IndexStat, mut native: Option<IndexNative>) -> crate::IndexStat {
    crate::IndexStat {
        base,
        mssql: native.as_mut().and_then(|facts| facts.mssql.take()),
        contention: native.as_mut().and_then(|facts| facts.contention.take()),
        docdb: native.and_then(|facts| facts.docdb),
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
            row.map_measurement(|measurement| {
                if let Some(measurement) = measurement {
                    native.insert(i, measurement);
                }
            })
        })
        .collect();
    (portable, native)
}

pub(super) fn join_resources(
    rows: Vec<portable_resources::ResourceSample>,
    mut native: BTreeMap<usize, Box<ResourceMeasurement>>,
) -> Vec<crate::ResourceSample> {
    rows.into_iter().enumerate().map(|(slot, row)| row.map_measurement(|()| native.remove(&slot))).collect()
}
