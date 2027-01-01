//! Source-qualified observations from the local operational read.
use std::collections::BTreeMap;

use crate::{
    docdb::NodeResourceRow,
    evidence::{YsqlTerminationObservation, root_tracker, unavailable_node},
    family::rights::{ALL_STATS, OPEN},
    long_waits::LONG_WAITS_SOURCE,
    row::{Columns, invalid},
};
use culprit_model::{
    Counter, DatabaseIdentity, MeasurementScope, NativeIdentity, ResetMarker, Result, UtcInstant,
    error::DeclaredRight,
    native_counters::{
        CounterNature, CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet, counter_number,
    },
    time::canonical_time,
    waits::{ActivityEvent, ActivityPeriod},
    workload::{family::StatementId, sampled::SampledTime},
};
use culprit_protocol::{
    NativeReadContext, NativeRow,
    saved_scan::{ActiveSamples, SampledStatement},
};
use culprit_yugabyte_portable::reports::{MemoryLimit, NodeResource};

pub struct OperationalHeader {
    pub target: DatabaseIdentity,
    pub node: String,
    /// The same node with the start of its process. An incident can ask it more, but only as long as that process runs. `None`
    /// if the node doesn't say when it started.
    pub execution: Option<NativeReadContext>,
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
    /// A source of its own, although the server has the same samples: the general history of a busy node never has room for
    /// all of them, and then nobody could say that no request waits any more.
    LongWaits,
    Activity,
    Terminations,
}
impl OperationalRead {
    /// In the order in which a read asks for them. The first ones may need more time than the others.
    pub const ALL: &[Self] = &[Self::Resources, Self::LongWaits, Self::Database, Self::Activity, Self::Terminations];
    /// The names of all of them, in the same order.
    pub const SOURCES: [&'static str; Self::ALL.len()] = {
        let mut names = [""; Self::ALL.len()];
        let mut at = 0;
        while at < names.len() {
            names[at] = Self::ALL[at].source();
            at += 1;
        }
        names
    };

    pub const fn source(self) -> &'static str {
        match self {
            Self::Database => "pg_stat_database",
            Self::Resources => "yb_servers_metrics",
            Self::LongWaits => LONG_WAITS_SOURCE,
            Self::Activity => "yb_active_session_history",
            Self::Terminations => "yb_terminated_queries",
        }
    }

    /// What a login needs to read all of it. Without `ALL_STATS` it finds only what its own role ran.
    pub fn needs(self) -> &'static [DeclaredRight] {
        match self {
            Self::Database => OPEN,
            Self::Resources => crate::CLUSTER,
            Self::LongWaits | Self::Activity | Self::Terminations => ALL_STATS,
        }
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

const HARD_LIMIT: &str = "tserver-root-hard-limit";
const SOFT_LIMIT: &str = "tserver-root-soft-limit";
/// Stands in the properties of a node instead of a limit in bytes.
const UNLIMITED: &str = "unlimited";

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
                (HARD_LIMIT, "hard_limit", row.hard_limit.as_deref(), memory.hard_limit.as_ref()),
                (SOFT_LIMIT, "soft_limit", row.soft_limit.as_deref(), memory.soft_limit.as_ref()),
            ] {
                match limit {
                    Some(MemoryLimit::Unlimited) => {
                        properties.insert(name.into(), UNLIMITED.into());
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

/// The state of a node as a scan has it, from its saved counters.
pub fn saved_node(counters: &NativeCounterSet) -> NodeResource {
    let number = |name| counter_number(counters, name);
    let property = |name: &str| counters.properties.get(name).map(String::as_str);
    let limit = |name| match property(name) {
        Some(UNLIMITED) => Some(MemoryLimit::Unlimited),
        _ => number(name).map(MemoryLimit::Bytes),
    };
    let available = property("available") == Some("true");
    let tracked = || root_tracker(number("tserver-root-tracked-bytes"), limit(HARD_LIMIT), limit(SOFT_LIMIT));
    NodeResource {
        available,
        process_memory: available.then(tracked),
        cpu_user_fraction: number("cpu-user-fraction"),
        cpu_system_fraction: number("cpu-system-fraction"),
        host_memory_total_bytes: number("host-memory-total"),
        host_memory_available_bytes: number("host-memory-available"),
        host_memory_free_bytes: number("host-memory-free"),
        ..unavailable_node(counters.identity.id.clone())
    }
}

/// What a reading of samples says about itself.
#[derive(Clone, Debug, PartialEq)]
pub struct SampledWindow {
    /// From here until the end of the requested time, no sample is missing. `None` if nobody knows that.
    pub whole_from: Option<String>,
    /// The node takes a sample this often. `None` if it doesn't say so.
    pub every_ms: Option<u32>,
}

const KIND: &str = "observation-kind";
const SAMPLED_WINDOW: &str = "sampled-window";
const SAMPLED_TASKS: &str = "sampled-tasks";
const SAMPLED_UNTIL: &str = "requested-end";
const WHOLE_FROM: &str = "whole-from";
const EVERY_MS: &str = "sampled-every-ms";
/// Sessions. The other components work for them at the same time.
const SESSIONS: &str = "YSQL";

/// One row for each reading, so that a time without any sample is known to be one without work.
pub fn sampled_window(
    node: &str,
    database_oid: u32,
    period: &ActivityPeriod,
    window: SampledWindow,
) -> Result<OperationalRow> {
    let mut properties = BTreeMap::from([
        (KIND.into(), SAMPLED_WINDOW.into()),
        ("requested-start".into(), period.requested_start.clone()),
        (SAMPLED_UNTIL.into(), period.requested_end.clone()),
    ]);
    properties.extend(window.whole_from.map(|from| (WHOLE_FROM.into(), from)));
    properties.extend(window.every_ms.map(|every| (EVERY_MS.into(), every.to_string())));
    checked_counters(NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity: node_identity(node, database_oid, SAMPLED_WINDOW),
        scope: MeasurementScope::Node,
        counters: Vec::new(),
        properties,
    })
}

/// What the rows of one reading say about the sessions. `Err` names what is missing for that.
pub fn active_samples<'a>(
    rows: impl IntoIterator<Item = (usize, &'a NativeCounterSet)>,
) -> std::result::Result<ActiveSamples, Unsampled> {
    let mut window = None;
    let mut whole = Sampled::default();
    let mut statements = BTreeMap::<&str, (Sampled, Vec<usize>)>::new();
    for (position, row) in rows {
        let property = |name: &str| row.properties.get(name).map(String::as_str);
        match property(KIND) {
            Some(SAMPLED_WINDOW) => window = Some((position, row)),
            Some(SAMPLED_TASKS) if property("component") == Some(SESSIONS) => {
                let sampled = Sampled::of(row).ok_or(Unsampled::Gaps)?;
                whole.add(sampled);
                if let Some(query) = property("query-id") {
                    let (own, rows) = statements.entry(query).or_default();
                    own.add(sampled);
                    rows.push(position);
                }
            }
            _ => {}
        }
    }
    let (row, window) = window.ok_or(Unsampled::Gaps)?;
    let at = |name| window.properties.get(name).and_then(|at| UtcInstant::parse(at).ok());
    let (from, until) = at(WHOLE_FROM).zip(at(SAMPLED_UNTIL)).ok_or(Unsampled::Gaps)?;
    let every_ms = window.properties.get(EVERY_MS).and_then(|every| every.parse().ok()).ok_or(Unsampled::Interval)?;
    let statements = statements.into_iter().map(|(query, (own, rows))| SampledStatement {
        id: StatementId::HashOnly { hash: query.to_owned(), schema: None },
        time: own.time(every_ms),
        rows,
    });
    Ok(ActiveSamples { from, until, whole: whole.time(every_ms), statements: statements.collect(), row })
}

/// Why nobody can say how long sessions were active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsampled {
    /// Some samples are missing, and it isn't known which.
    Gaps,
    Interval,
}

#[derive(Clone, Copy, Default)]
struct Sampled {
    observations: f64,
    /// A node with too many sessions samples some of them, and each of those stands for several.
    weighted: f64,
}

impl Sampled {
    fn of(row: &NativeCounterSet) -> Option<Self> {
        let value = |name| {
            let counter = row.counters.iter().find(|counter| counter.key == name)?;
            match counter.value {
                MeasurementValue::Real(value) => Some(value),
                _ => None,
            }
        };
        Some(Self { observations: value("observations")?, weighted: value("weighted-task-observations")? })
    }

    fn add(&mut self, other: Self) {
        self.observations += other.observations;
        self.weighted += other.weighted;
    }

    fn time(self, every_ms: u32) -> SampledTime {
        SampledTime { estimated_ms: self.weighted * f64::from(every_ms), samples: self.observations as u32 }
    }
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
        (SAMPLED_UNTIL.into(), requested_end.to_owned()),
        (KIND.into(), SAMPLED_TASKS.into()),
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

#[cfg(test)]
mod tests;
