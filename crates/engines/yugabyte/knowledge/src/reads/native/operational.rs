//! Bounded native observations share their application readers. Samples and retained records never become rates.
use super::{
    long_waits::{self, Limits, Others},
    metadata::Metadata,
    *,
};
use crate::{
    docdb::{NodeId, database_counters_sql},
    operational::{
        OperationalRead as Kind, OperationalRow, decode_ash_event_counters, decode_database_counters, sampled_window,
    },
};
use culprit_model::{
    coverage::SourcePart, native_counters::NativeCounterSet, snapshot_options::SnapshotOptions,
    wire_leaves::parse_utc_instant,
};
use culprit_protocol::text_query::{NoticeRead, TimedQuery};
use culprit_yugabyte_portable::reports::NodeResources;
use std::time::Duration;

/// How far back one capture looks. The regular schedule reads as often as that.
pub(crate) const WINDOW_MINUTES: u32 = 5;

/// What one source answered.
pub struct Answer {
    pub records: Vec<OperationalRow>,
    pub complete: bool,
    /// Why it isn't complete, if the read knows it.
    pub part: Option<SourcePart>,
}

pub async fn read(
    kind: Kind,
    io: &mut (impl NoticeRead + TimedQuery),
    meta: &Metadata,
    limits: &mut Limits,
    nodes: &mut Others,
) -> Result<Answer> {
    let mut records = vec![];
    let (mut complete, mut part) = (true, None);
    let mut probe = meta.probe.clone();
    // Historical buffers are read locally. Global FDW views can materialize unbounded remote buffers before
    // applying LIMIT. Node identity remains explicit; no local poll claims all cluster history.
    probe.global = false;
    let options = SnapshotOptions { plans: 0, ..Default::default() }.with_window_minutes(WINDOW_MINUTES)?;
    match kind {
        Kind::LongWaits => {
            let (waits, missing) = long_waits::read(io, meta, limits, nodes).await?;
            (complete, part) = (missing.is_none(), missing);
            records.extend(waits.into_iter().map(OperationalRow::Counters));
        }
        Kind::Database => {
            let rows = io.query(&database_counters_sql(probe.oid), 2).await?;
            for row in rows {
                records.push(decode_database_counters(&row, &meta.node, meta.probe.oid)?);
            }
        }
        Kind::Resources => {
            let reading = crate::reads::resources::read_native(io, limits.rows).await?;
            complete = !reading.view.partial;
            limits.spend(took(&reading.view).unwrap_or(limits.time));
            let hang = reading.view.nodes.iter().filter(|node| !node.available);
            nodes.hang = hang.map(|node| NodeId::parse(&node.node)).collect::<Result<_>>()?;
            for mut counters in reading.counters {
                counters.properties.insert("observed-from".into(), reading.view.observed_from.clone());
                counters.properties.insert("observed-until".into(), reading.view.observed_until.clone());
                records.push(record_set(counters)?);
            }
        }
        Kind::Activity => {
            let reading = crate::reads::ash::read_samples(io, &probe, &options, limits.rows).await?;
            let history = reading.history;
            complete = !history.period.partial;
            records.push(sampled_window(&meta.node, meta.probe.oid, &history.period, reading.window)?);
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
            let history = crate::reads::terminations::read_from(io, &probe, &options, limits.rows).await?;
            complete = !history.partial;
            for event in history.events {
                let observation =
                    crate::evidence::YsqlTerminationObservation::from_local_event(&meta.node, meta.probe.oid, event)?;
                observation.key()?;
                records.push(OperationalRow::Termination(observation));
            }
        }
    }
    Ok(Answer { records, complete, part })
}

/// How long the nodes needed for their answer, by the clock of the one that asked them.
fn took(view: &NodeResources) -> Option<Duration> {
    let [from, until] = [&view.observed_from, &view.observed_until].map(|at| parse_utc_instant(at).ok());
    (until? - from?).to_std().ok()
}

fn record_set(counters: NativeCounterSet) -> Result<OperationalRow> {
    counters.key()?;
    Ok(OperationalRow::Counters(counters))
}
