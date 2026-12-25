//! Source-qualified observations from the local operational read.
use std::collections::BTreeMap;

use crate::{
    docdb::NodeResourceRow,
    evidence::YsqlTerminationObservation,
    row::{Columns, invalid},
};
use culprit_model::{
    Counter, DatabaseIdentity, MeasurementScope, NativeIdentity, ResetMarker, Result,
    native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet},
    time::canonical_time,
    waits::ActivityEvent,
};
use culprit_protocol::NativeRow;
use culprit_yugabyte_portable::reports::{MemoryLimit, NodeResource};

pub struct OperationalHeader {
    pub target: DatabaseIdentity,
    pub node: String,
    pub observed_from: String,
}
#[derive(Clone)]
pub enum OperationalRow {
    Counters(NativeCounterSet),
    Termination(YsqlTerminationObservation),
}
#[derive(Clone, Copy)]
pub enum OperationalRead {
    Database,
    Resources,
    Activity,
    Terminations,
}
impl OperationalRead {
    pub const ALL: &[Self] = &[Self::Database, Self::Resources, Self::Activity, Self::Terminations];
    pub fn source(self) -> &'static str {
        match self {
            Self::Database => "pg_stat_database",
            Self::Resources => "yb_servers_metrics",
            Self::Activity => "yb_active_session_history",
            Self::Terminations => "yb_terminated_queries",
        }
    }

    /// Without `pg_read_all_stats` a login finds only what its own role ran.
    pub fn needs_all_stats(self) -> bool {
        matches!(self, Self::Activity | Self::Terminations)
    }
}

fn node_identity(node: &str, database_oid: u32, id: &str) -> NativeIdentity {
    NativeIdentity::new(id).qualified("node", node).qualified("database_oid", database_oid.to_string())
}

fn real_sample(
    name: &str,
    value: f64,
    unit: CounterUnit,
    scope: MeasurementScope,
    source: &str,
) -> Result<NativeCounterSample> {
    if !value.is_finite() || value < 0.0 {
        return Err(invalid());
    }
    Ok(NativeCounterSample {
        value: MeasurementValue::Real(value),
        ..NativeCounterSample::gauge(name, 0, unit, scope, source, name)
    })
}

fn checked_counters(counters: NativeCounterSet) -> Result<OperationalRow> {
    counters.key()?;
    Ok(OperationalRow::Counters(counters))
}

pub fn decode_database_counters(row: &impl NativeRow, node: &str, database_oid: u32) -> Result<OperationalRow> {
    let cols = Columns(row);
    let source = OperationalRead::Database.source();
    let reset = cols
        .value("reset")?
        .filter(|time| canonical_time(time).is_ok())
        .map(|time| ResetMarker::At(time.to_owned()))
        .unwrap_or(ResetMarker::Unknown);
    let mut counters = vec![];
    for (name, total) in
        [("sessions", false), ("commits", true), ("rollbacks", true), ("deadlocks", true), ("conflicts", true)]
    {
        let mut counter = NativeCounterSample::gauge(
            name,
            cols.required::<u64>(name)?,
            CounterUnit::Count,
            MeasurementScope::Node,
            source,
            name,
        );
        if total {
            counter.nature = CounterNature::Cumulative;
            counter.reset = reset.clone();
        }
        counters.push(counter);
    }
    checked_counters(NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: node_identity(node, database_oid, "database-counters"),
        scope: MeasurementScope::Node,
        counters,
        properties: BTreeMap::new(),
    })
}

pub fn decode_node_resource_counters(row: Option<&NodeResourceRow>, node: &NodeResource) -> Result<NativeCounterSet> {
    let mut counters = vec![];
    let source = OperationalRead::Resources.source();
    let mut properties =
        BTreeMap::from([("available".into(), node.available.to_string()), ("shared-host".into(), "true".into())]);
    for (name, value) in
        [("cpu-user-fraction", node.cpu_user_fraction), ("cpu-system-fraction", node.cpu_system_fraction)]
    {
        if let Some(value) = value {
            counters.push(NativeCounterSample {
                value: MeasurementValue::Real(value),
                ..NativeCounterSample::gauge(name, 0, CounterUnit::Ratio, MeasurementScope::Node, source, name)
            });
        }
    }
    if let Some(row) = row.filter(|_| node.available) {
        for (name, column, value) in [
            ("host-memory-total", "total", row.total),
            ("host-memory-available", "available", row.available),
            ("host-memory-free", "free", row.free),
            ("tserver-root-tracked-bytes", "tracked", row.tracked),
        ] {
            if let Some(value) = value {
                counters.push(NativeCounterSample::gauge(
                    name,
                    value.get(),
                    CounterUnit::Bytes,
                    MeasurementScope::Node,
                    source,
                    column,
                ));
            }
        }
        if let Some(memory) = &node.process_memory {
            for (name, column, declared, limit) in [
                ("tserver-root-hard-limit", "hard_limit", row.hard_limit.as_deref(), memory.hard_limit.as_ref()),
                ("tserver-root-soft-limit", "soft_limit", row.soft_limit.as_deref(), memory.soft_limit.as_ref()),
            ] {
                match limit {
                    Some(MemoryLimit::Unlimited) => {
                        properties.insert(name.into(), "unlimited".into());
                    }
                    Some(MemoryLimit::Bytes(_)) => {
                        let value = Counter::parse(declared.ok_or_else(invalid)?)?.get();
                        counters.push(NativeCounterSample::gauge(
                            name,
                            value,
                            CounterUnit::Bytes,
                            MeasurementScope::Node,
                            source,
                            column,
                        ));
                    }
                    None => {}
                }
            }
        }
    }
    Ok(NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: NativeIdentity::new(&node.node).qualified("node", &node.node),
        scope: MeasurementScope::Node,
        counters,
        properties,
    })
}

pub fn decode_ash_event_counters(
    node: &str,
    database_oid: u32,
    requested_start: &str,
    requested_end: &str,
    event: ActivityEvent,
) -> Result<OperationalRow> {
    let source = OperationalRead::Activity.source();
    let id =
        serde_json::to_string(&(&event.node, &event.query_id, &event.component, &event.category, &event.wait_event))
            .map_err(|_| invalid())?;
    let mut properties = BTreeMap::from([
        ("category".into(), event.category),
        ("component".into(), event.component),
        ("wait-event".into(), event.wait_event),
        ("requested-start".into(), requested_start.to_owned()),
        ("requested-end".into(), requested_end.to_owned()),
        ("observation-kind".into(), "sampled-tasks".into()),
    ]);
    if let Some(query) = event.query_id {
        properties.insert("query-id".into(), query);
    }
    checked_counters(NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: node_identity(node, database_oid, &id),
        scope: MeasurementScope::Node,
        counters: vec![
            real_sample("observations", event.observations, CounterUnit::Count, MeasurementScope::Node, source)?,
            real_sample(
                "weighted-task-observations",
                event.weighted_observations,
                CounterUnit::Count,
                MeasurementScope::Node,
                source,
            )?,
        ],
        properties,
    })
}
