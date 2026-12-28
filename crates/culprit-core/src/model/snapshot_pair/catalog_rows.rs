use super::{BTreeMap, IndexNative, ResourceMeasurement, TableNative};
use culprit_model::{catalog, resources as portable_resources};
use culprit_protocol::WithOwn;

pub(super) fn split_tables(rows: Vec<crate::TableStat>) -> (Vec<catalog::TableStat>, BTreeMap<usize, TableNative>) {
    let mut native = BTreeMap::new();
    let portable = rows
        .into_iter()
        .enumerate()
        .map(|(i, row)| {
            let base = row.base;
            if let Some(facts) = row.native {
                native.insert(i, TableNative { schema: base.schema.clone(), name: base.name.clone(), facts });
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

fn join_table(base: catalog::TableStat, native: Option<TableNative>) -> crate::TableStat {
    crate::TableStat { base, native: native.map(|row| row.facts) }
}

pub(super) fn split_indexes(rows: Vec<crate::IndexStat>) -> (Vec<catalog::IndexStat>, BTreeMap<usize, IndexNative>) {
    let mut native = BTreeMap::new();
    let portable = rows
        .into_iter()
        .enumerate()
        .map(|(i, row)| {
            let crate::IndexStat { base, native: facts } = row;
            if let Some(facts) = facts {
                native.insert(
                    i,
                    IndexNative {
                        schema: base.schema.clone(),
                        table: base.table.clone(),
                        name: base.name.clone(),
                        facts,
                    },
                );
            }
            base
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

fn join_index(base: catalog::IndexStat, native: Option<IndexNative>) -> crate::IndexStat {
    crate::IndexStat { base, native: native.map(|native| native.facts) }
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

/// A saved row with what only its own engine knows about it.
#[cfg(engine_keeps = "table")]
impl<Own> From<WithOwn<catalog::TableStat, Own>> for crate::TableStat
where
    crate::NativeTableFacts: From<Own>,
{
    fn from(table: WithOwn<catalog::TableStat, Own>) -> Self {
        Self { native: Some(table.native.into()), ..table.row.into() }
    }
}

impl<Own> From<WithOwn<catalog::IndexStat, Option<Own>>> for crate::IndexStat
where
    crate::NativeIndexFacts: From<Own>,
{
    fn from(index: WithOwn<catalog::IndexStat, Option<Own>>) -> Self {
        Self { native: index.native.map(Into::into), ..index.row.into() }
    }
}
