use crate::read::NoticeRead;
use crate::{global, probe::Probe};
use culprit_core::{Capability, Coverage, Pressure, Result, SnapshotDraft as Snapshot, SourceState, t};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
mod tests;

use culprit_yugabyte_knowledge::{
    DocdbRead, YugabyteRow,
    docdb::{CounterEpoch, NodeId, ReadOutcome, common_epoch, database_epochs_sql, index_reads, index_usage_sql},
};

async fn epochs(session: &mut impl NoticeRead, probe: &Probe) -> Result<Vec<CounterEpoch>> {
    let rows = session.query(&database_epochs_sql(probe.oid, MAX_NODES as u32), MAX_NODES + 1).await?;
    if rows.len() > MAX_NODES {
        return Err(culprit_core::telemetry::CollectionStop::RowLimit.error());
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

pub(crate) async fn read(
    session: &mut impl NoticeRead,
    probe: &Probe,
    snapshot: &mut Snapshot,
    coverage: &mut Coverage,
) {
    // A previous successful global read cannot authorize absence after a later incomplete observation.
    snapshot.set_index_usage_scope(Some(culprit_core::operations::IndexUsageScope::ConnectedMember));
    if !probe.global {
        coverage.recorded_message(
            &DocdbRead::IndexUsage.source(),
            SourceState::Unavailable,
            culprit_core::message!("provider.yugabyte.coverage.index_usage_local"),
        );
        coverage.lacking(
            Capability::IndexUsage,
            culprit_core::message!("provider.yugabyte.capability.index_usage.local"),
            Some(t!("provider.yugabyte.capability.index_usage.global_views")),
        );
        return;
    }
    snapshot.set_index_usage_scope(None);
    let notices = session.notices();
    let inventory = global::nodes_from(session).await;
    if let Err(error) = &inventory {
        coverage.read::<()>(&DocdbRead::IndexUsage.source(), Err(error.clone()));
        coverage.lacking(
            Capability::IndexUsage,
            culprit_core::message!("provider.yugabyte.capability.index_usage.contributors"),
            None,
        );
        return;
    }
    let before = epochs(session, probe).await;
    let limit = culprit_core::limits::MAX_RESULT_ROWS - 1;
    let sql = index_usage_sql(true, limit as u32).expect("the global index view is available");
    let rows = coverage.read_rows(
        &DocdbRead::IndexUsage.source(),
        session.query(&sql, limit + 1).await.and_then(|rows| {
            if rows.len() > limit {
                return Err(culprit_core::telemetry::CollectionStop::RowLimit.error());
            }
            Ok(rows)
        }),
    );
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
    let Some(rows) = rows.filter(|_| complete) else {
        coverage.partial(
            &DocdbRead::IndexUsage.source(),
            culprit_core::message!("provider.yugabyte.coverage.index_usage_changed"),
        );
        coverage.lacking(
            Capability::IndexUsage,
            culprit_core::message!("provider.yugabyte.capability.index_usage.contributors"),
            None,
        );
        return;
    };
    let epochs = before.unwrap_or_default();
    let nodes = epochs.iter().map(|epoch| epoch.node.clone()).collect::<BTreeSet<NodeId>>();
    let observations = ReadOutcome::Complete(epochs);
    let reset = common_epoch(&nodes, &nodes, &observations, &observations).map(|at| at.as_str());
    let count = nodes.len();
    let mut usage = BTreeMap::new();
    let mut partial = false;
    for row in rows {
        let Ok(YugabyteRow::IndexUsage(row)) = DocdbRead::IndexUsage.decode(|name| row.value(name)) else {
            partial = true;
            continue;
        };
        if row.nodes as usize != count {
            partial = true;
            continue;
        }
        let reads = index_reads(&row, count, complete).map(|value| value.get() as f64);
        let key = (row.schemaname, row.relname, row.indexrelname);
        if usage.insert(key, reads).is_some() {
            partial = true;
        }
    }
    for index in &mut snapshot.indexes {
        let key = (index.schema.clone(), index.table.clone(), index.name.clone());
        if let Some(reads) = usage.get(&key) {
            index.reads = *reads;
            index.counters_since = reset.map(str::to_string);
        } else {
            partial = true;
        }
    }
    if partial {
        coverage.partial(
            &DocdbRead::IndexUsage.source(),
            culprit_core::message!("provider.yugabyte.coverage.index_usage_partial"),
        );
        coverage.lacking(
            Capability::IndexUsage,
            culprit_core::message!("provider.yugabyte.capability.index_usage.partial"),
            None,
        );
    } else {
        // This proves today's contributors. A member removed since these counters began can have unseen reads.
        snapshot.set_index_usage_scope(Some(culprit_core::operations::IndexUsageScope::ObservedMembers));
        coverage.delivered(Capability::IndexUsage);
    }
    let common_reset = reset.filter(|at| {
        observations.complete().is_some_and(|epochs| {
            epochs.iter().all(|epoch| epoch.reset.as_ref().is_some_and(|reset| reset.as_str() == *at))
        })
    });
    if let Some(hours) = common_reset
        .and_then(culprit_core::format::epoch_seconds)
        .zip(culprit_core::format::epoch_seconds(&probe.now))
        .map(|(a, b)| (b - a) / 3600.0)
        .filter(|h| *h >= 0.0)
    {
        snapshot.pressure.get_or_insert_with(Pressure::default).uptime_hours = Some(hours);
    } else {
        coverage.note("YSQL index history", culprit_core::message!("provider.yugabyte.coverage.index_usage_epochs"));
    }
}
