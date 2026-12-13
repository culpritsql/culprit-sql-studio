//! Bounded native observations share their application readers. Samples and retained records never become rates.
use super::{metadata::Metadata, *};
use culprit_model::{native_counters::NativeCounterSet, snapshot_options::SnapshotOptions};
use culprit_pgwire_host::{QueryRead, ReadSession};
use culprit_protocol::CollectionBudget;
use culprit_yugabyte_knowledge::{
    docdb::database_counters_sql,
    operational::{OperationalRead as Kind, OperationalRow, decode_ash_event_counters, decode_database_counters},
};

pub(crate) async fn read(
    kind: Kind,
    io: &mut ReadSession,
    meta: &Metadata,
    budget: &CollectionBudget,
) -> Result<(Vec<OperationalRow>, bool)> {
    let mut records = vec![];
    let mut complete = true;
    let mut probe = meta.probe.clone();
    // Historical buffers are read locally. Global FDW views can materialize unbounded remote buffers before
    // applying LIMIT. Node identity remains explicit; no local poll claims all cluster history.
    probe.global = false;
    let options = SnapshotOptions { plans: 0, ..Default::default() }.with_window_minutes(5)?;
    match kind {
        Kind::Database => {
            let rows = io.query(&database_counters_sql(probe.oid), 2).await?;
            for row in rows {
                records.push(decode_database_counters(&row, &meta.node, meta.probe.oid)?);
            }
        }
        Kind::Resources => {
            let reading = crate::resources::read_native(
                io,
                crate::global::MAX_FANOUT_NODES.min(budget.max_snapshot_rows as usize),
            )
            .await?;
            complete = !reading.view.partial;
            for mut counters in reading.counters {
                counters.properties.insert("observed-from".into(), reading.view.observed_from.clone());
                counters.properties.insert("observed-until".into(), reading.view.observed_until.clone());
                records.push(record_set(counters)?);
            }
        }
        Kind::Activity => {
            let reading =
                crate::ash::read_local_requests(io, &probe, &options, budget.max_snapshot_rows as usize).await?;
            records.extend(reading.storage_waits.into_iter().map(OperationalRow::Counters));
            let history = reading.history;
            complete = !history.period.partial;
            for event in history.events {
                records.push(decode_ash_event_counters(
                    &meta.node,
                    meta.probe.oid,
                    &history.period.requested_start,
                    &history.period.requested_end,
                    event,
                )?);
            }
        }
        Kind::Terminations => {
            let history =
                crate::terminations::read_from(io, &probe, &options, budget.max_snapshot_rows as usize).await?;
            complete = !history.partial;
            for event in history.events {
                let observation = culprit_yugabyte_knowledge::evidence::YsqlTerminationObservation::from_local_event(
                    &meta.node,
                    meta.probe.oid,
                    event,
                )?;
                observation.key()?;
                records.push(OperationalRow::Termination(observation));
            }
        }
    }
    Ok((records, complete))
}

fn record_set(counters: NativeCounterSet) -> Result<OperationalRow> {
    counters.key()?;
    Ok(OperationalRow::Counters(counters))
}
