use crate::reads::{catalog::FirstRows, global, probe::Probe};
use culprit_model::{
    Capability, CountedFrom, CounterStart, Coverage, Result, SourceState, UtcInstant,
    catalog::{IndexStat, TableStat},
};
use culprit_protocol::text_query::NoticeRead;
use culprit_yugabyte_portable::PARTITIONED_TABLE_KIND;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
mod tests;

use crate::{
    DocdbRead, YugabyteRow,
    docdb::{CounterEpoch, NodeId, ReadOutcome, common_epoch, database_epochs_sql, index_reads, index_usage_sql},
    scan::IndexPopulation,
};

async fn epochs(session: &mut impl NoticeRead, probe: &Probe) -> Result<Vec<CounterEpoch>> {
    let rows = session.query(&database_epochs_sql(probe.oid, MAX_NODES as u32), MAX_NODES + 1).await?;
    if rows.len() > MAX_NODES {
        return Err(culprit_protocol::CollectionStop::RowLimit.error());
    }
    let mut ids = BTreeSet::new();
    let mut epochs = rows
        .iter()
        .map(|row| match DocdbRead::CounterEpochs.decode(|name| row.value(name))? {
            YugabyteRow::CounterEpochs(epoch) if ids.insert(epoch.node.clone()) => Ok(epoch),
            _ => Err(crate::row::invalid()),
        })
        .collect::<Result<Vec<_>>>()?;
    epochs.sort_by(|left, right| left.node.cmp(&right.node));
    Ok(epochs)
}

const MAX_NODES: usize = 1000;

/// Also returns the start of the counters, if all nodes count from the same reset.
pub async fn read(
    session: &mut impl NoticeRead,
    probe: &Probe,
    tables: &[TableStat],
    indexes: &mut [IndexStat],
    coverage: &mut Coverage,
) -> (IndexPopulation, Option<CountedFrom>) {
    // A previous successful global read cannot authorize absence after a later incomplete observation.
    if !probe.global {
        coverage.recorded(
            &DocdbRead::IndexUsage.source(),
            SourceState::Unavailable,
            culprit_model::message!("provider.yugabyte.coverage.index_usage_local"),
        );
        coverage.lacking(
            Capability::IndexUsage,
            culprit_model::message!("provider.yugabyte.capability.index_usage.local"),
            Some(
                probe.no_global_views().unwrap_or_else(|| {
                    culprit_model::message!("provider.yugabyte.capability.index_usage.global_views")
                }),
            ),
        );
        return (IndexPopulation::LocalMember, None);
    }
    let notices = session.notices();
    let inventory = global::nodes_from(session).await;
    if let Err(error) = &inventory {
        coverage.read::<()>(&DocdbRead::IndexUsage.source(), Err(error.clone()));
        coverage.lacking(
            Capability::IndexUsage,
            culprit_model::message!("provider.yugabyte.capability.index_usage.contributors"),
            None,
        );
        return (IndexPopulation::Unqualified, None);
    }
    let before = epochs(session, probe).await;
    let limit = culprit_model::limits::MAX_RESULT_ROWS;
    let sql = index_usage_sql(true, limit as u32).expect("the global index view is available");
    let rows = session.query(&sql, limit).await.and_then(|rows| FirstRows::read(rows, Ok));
    let usage = FirstRows::told(rows, &DocdbRead::IndexUsage.source(), coverage);
    let after = epochs(session, probe).await;
    let last_inventory = global::nodes_from(session).await;
    let complete = before
        .as_ref()
        .ok()
        .zip(after.as_ref().ok())
        .zip(inventory.as_ref().ok())
        .zip(last_inventory.as_ref().ok())
        .is_some_and(|(((a, b), expected), last)| {
            a == b
                && expected == last
                && a.iter().map(|epoch| epoch.node.as_str()).eq(expected.iter().map(String::as_str))
        })
        && session.notices() == notices;
    let Some(usage) = usage.filter(|_| complete) else {
        coverage.partial(
            &DocdbRead::IndexUsage.source(),
            culprit_model::message!("provider.yugabyte.coverage.index_usage_changed"),
        );
        coverage.lacking(
            Capability::IndexUsage,
            culprit_model::message!("provider.yugabyte.capability.index_usage.contributors"),
            None,
        );
        return (IndexPopulation::Unqualified, None);
    };
    let epochs = before.unwrap_or_default();
    let nodes = epochs.iter().map(|epoch| epoch.node.clone()).collect::<BTreeSet<NodeId>>();
    let observations = ReadOutcome::Complete(epochs);
    let reset = common_epoch(&nodes, &nodes, &observations, &observations).map(|at| at.as_str());
    // Only partitions have rows. So no node counts how often it read the index of the whole table, and none lacks that count.
    let partitioned: BTreeSet<_> = tables
        .iter()
        .filter(|table| table.kind.as_deref() == Some(PARTITIONED_TABLE_KIND))
        .map(|table| (table.schema.as_str(), table.name.as_str()))
        .collect();
    let is_counted = |index: &IndexStat| !partitioned.contains(&(index.schema.as_str(), index.table.as_str()));
    let partial = apply_usage(usage, &nodes, indexes, reset, is_counted);
    let population = if partial {
        coverage.partial(
            &DocdbRead::IndexUsage.source(),
            culprit_model::message!("provider.yugabyte.coverage.index_usage_partial"),
        );
        coverage.lacking(
            Capability::IndexUsage,
            culprit_model::message!("provider.yugabyte.capability.index_usage.partial"),
            None,
        );
        IndexPopulation::Unqualified
    } else {
        // This proves today's contributors. A member removed since these counters began can have unseen reads.
        coverage.delivered(Capability::IndexUsage);
        IndexPopulation::ObservedMembers
    };
    let common_reset = reset.filter(|at| {
        observations.complete().is_some_and(|epochs| {
            epochs.iter().all(|epoch| epoch.reset.as_ref().is_some_and(|reset| reset.as_str() == *at))
        })
    });
    let from = common_reset
        .and_then(|at| UtcInstant::parse(at).ok())
        .map(|at| CountedFrom { at, proof: CounterStart::StatisticsReset })
        .filter(|from| from.hours_until(&probe.now).is_some());
    if from.is_none() {
        coverage.note("YSQL index history", culprit_model::message!("provider.yugabyte.coverage.index_usage_epochs"));
    }
    (population, from)
}

/// Only a complete set of distinct native contributors can qualify this index. A repeated aggregate
/// for the same catalog key is also ambiguous, regardless of which row arrived first. An index for which the list had no
/// room has no count, and that says nothing against the others.
fn apply_usage(
    list: FirstRows<culprit_protocol::text_query::Row>,
    nodes: &BTreeSet<NodeId>,
    indexes: &mut [IndexStat],
    reset: Option<&str>,
    is_counted: impl Fn(&IndexStat) -> bool,
) -> bool {
    use std::collections::btree_map::Entry;
    let mut usage = BTreeMap::new();
    let mut partial = false;
    let is_cut = list.is_cut();
    for native in list.rows {
        let Ok(YugabyteRow::IndexUsage(row)) = DocdbRead::IndexUsage.decode(|name| native.value(name)) else {
            partial = true;
            continue;
        };
        let observed = native.value("contributors").flatten().is_some_and(|ids| same_members(ids, nodes));
        let reads = index_reads(&row, nodes.len(), observed).and_then(|value| value.exact_count());
        partial |= reads.is_none();
        let key = (row.schemaname, row.relname, row.indexrelname);
        match usage.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(reads);
            }
            Entry::Occupied(mut slot) => {
                slot.insert(None);
                partial = true;
            }
        }
    }
    for index in indexes {
        let key = (index.schema.clone(), index.table.clone(), index.name.clone());
        let counted = usage.get(&key);
        index.reads = counted.copied().flatten().map(|count| count as f64);
        index.counters_since = index.reads.and(reset).map(str::to_string);
        let had_no_room = is_cut && counted.is_none();
        partial |= index.reads.is_none() && is_counted(index) && !had_no_room;
    }
    partial
}

fn same_members(ids: &str, expected: &BTreeSet<NodeId>) -> bool {
    let mut observed = BTreeSet::new();
    for raw in ids.split(',') {
        let Ok(node) = NodeId::parse(raw) else { return false };
        if !expected.contains(&node) || !observed.insert(node) {
            return false;
        }
    }
    &observed == expected
}
