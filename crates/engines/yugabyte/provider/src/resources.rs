//! Shared host and TServer measurements. Never substitute them for database-specific pressure or RSS.
use crate::global;
use culprit_core::{Coverage, Error, ErrorCode, MemoryLimit, NodeResource, NodeResources, ProcessMemory, Result};
use culprit_model::Counter;
#[cfg(test)]
use culprit_pgwire::ObservedSession;
#[cfg(test)]
use culprit_pgwire_host::BorrowedRead;
use culprit_pgwire_host::NoticeRead;
use culprit_yugabyte_knowledge::{
    DocdbRead, YugabyteRow,
    docdb::{NodeId, NodeResources as NativeResources, resources_sql},
};
use std::collections::BTreeMap;

const MAX_NODES: usize = 1000;

pub(crate) async fn collect(session: &mut impl NoticeRead, coverage: &mut Coverage) -> Option<NodeResources> {
    let result =
        crate::read::substep_deadline(culprit_core::limits::OBSERVE_TIMEOUT, read_from(session, MAX_NODES)).await;
    let data = coverage.read(&DocdbRead::NodeResources.source(), result)?;
    coverage.completed(&DocdbRead::NodeResources.source(), data.nodes.len());
    if data.partial {
        coverage.partial(
            &DocdbRead::NodeResources.source(),
            culprit_core::message!("provider.yugabyte.coverage.resources_partial"),
        );
    }
    Some(data)
}

async fn clock(session: &mut impl NoticeRead) -> Result<String> {
    session
        .query(&format!("SELECT {} AS at", crate::probe::timestamp("clock_timestamp()")), 2)
        .await?
        .into_iter()
        .next()
        .map(|r| r.string("at"))
        .filter(|s| culprit_core::format::epoch_seconds(s).is_some())
        .ok_or_else(|| Error::invalid(culprit_core::message!("provider.yugabyte.error.invalid_resource_time")))
}

fn limit(value: Option<&str>, partial: &mut bool) -> Option<MemoryLimit> {
    match value {
        Some("-1") => Some(MemoryLimit::Unlimited),
        value => {
            let bytes = value.and_then(|value| Counter::parse(value).ok()).map(|value| value.get() as f64);
            *partial |= bytes.is_none();
            bytes.map(MemoryLimit::Bytes)
        }
    }
}

fn unavailable(node: String) -> NodeResource {
    NodeResource {
        node,
        available: false,
        cpu_user_fraction: None,
        cpu_system_fraction: None,
        host_memory_total_bytes: None,
        host_memory_available_bytes: None,
        host_memory_free_bytes: None,
        process_memory: None,
    }
}

#[cfg(test)]
pub(crate) async fn read(session: &ObservedSession, maximum: usize) -> Result<NodeResources> {
    read_from(&mut BorrowedRead::new(session), maximum).await
}
pub(crate) struct ResourceReading {
    pub view: NodeResources,
    pub counters: Vec<culprit_core::telemetry::NativeCounterSet>,
}
pub(crate) async fn read_from(session: &mut impl NoticeRead, maximum: usize) -> Result<NodeResources> {
    Ok(read_native(session, maximum).await?.view)
}
pub(crate) async fn read_native(session: &mut impl NoticeRead, maximum: usize) -> Result<ResourceReading> {
    let maximum = maximum.clamp(1, MAX_NODES);
    let notices = session.notices();
    let before = Ok::<_, culprit_core::Error>(global::nodes_from(session).await?);
    let observed_from = clock(session).await?;
    // The native function fans out independently of global-view configuration. Project only known scalars;
    // do not transfer the full JSON object, node addresses or free-form RPC errors.
    let sql = resources_sql(maximum as u32);
    let rows = session.query(&sql, maximum + 1).await.map_err(|error| {
        if error.code == ErrorCode::PermissionDenied {
            error.with_hint(culprit_core::message!("provider.yugabyte.error.resources_privilege_hint"))
        } else {
            error
        }
    })?;
    let truncated = rows.len() > maximum;
    let rows = rows.into_iter().take(maximum);
    let observed_until = clock(session).await?;
    let after = global::nodes_from(session).await;
    let mut partial = truncated || session.notices() != notices;
    partial |=
        culprit_core::format::epoch_seconds(&observed_until) < culprit_core::format::epoch_seconds(&observed_from);
    let mut nodes = BTreeMap::new();
    let mut native = BTreeMap::new();
    for row in rows {
        let decoded = DocdbRead::NodeResources.decode(|name| row.value(name));
        let (node, entry) = match decoded {
            Ok(YugabyteRow::NodeResources(point)) => {
                let node = point.uuid.as_str().to_owned();
                let entry = project(&point, &mut partial);
                native.insert(node.clone(), native_measurements(Some(&point), &entry)?);
                (node, entry)
            }
            _ => {
                partial = true;
                let Some(node) = row.text("uuid").and_then(|id| NodeId::parse(&id).ok()) else { continue };
                let node: String = node.into();
                native.remove(&node);
                (node.clone(), unavailable(node))
            }
        };
        if nodes.insert(node, entry).is_some() {
            partial = true;
        }
    }
    let nodes_expected = match before.ok().zip(after.ok()) {
        Some((a, b)) if a == b => {
            partial |= a.len() != nodes.len() || nodes.keys().any(|n| !a.contains(n));
            for node in &a {
                if nodes.len() >= maximum {
                    break;
                }
                nodes.entry(node.clone()).or_insert_with(|| unavailable(node.clone()));
            }
            Some(a.len())
        }
        _ => {
            partial = true;
            None
        }
    };
    let notes = vec![
        culprit_core::message!("provider.yugabyte.resources.shared"),
        culprit_core::message!("provider.yugabyte.resources.cpu"),
        culprit_core::message!("provider.yugabyte.resources.memory"),
    ];
    let source_message = culprit_core::message!("provider.yugabyte.resources.source");
    let view = NodeResources {
        source: culprit_core::LocalizedText::new(source_message),
        observed_from,
        observed_until,
        nodes_expected,
        partial,
        notes: notes.into_iter().map(culprit_core::LocalizedText::new).collect(),
        nodes: nodes.into_values().collect(),
    };
    let counters = view
        .nodes
        .iter()
        .map(|node| native.remove(&node.node).map(Ok).unwrap_or_else(|| native_measurements(None, node)))
        .collect::<Result<Vec<_>>>()?;
    Ok(ResourceReading { view, counters })
}

fn project(row: &NativeResources, partial: &mut bool) -> NodeResource {
    let mut entry = unavailable(row.uuid.as_str().to_owned());
    if row.status != "OK" {
        *partial = true;
        return entry;
    }
    let bytes = |value: Option<Counter>| value.map(|value| value.get() as f64);
    entry.cpu_user_fraction = row.cpu_user;
    entry.cpu_system_fraction = row.cpu_system;
    entry.host_memory_total_bytes = bytes(row.total);
    entry.host_memory_available_bytes = bytes(row.available);
    entry.host_memory_free_bytes = bytes(row.free);
    let tracked_bytes = bytes(row.tracked);
    *partial |= [
        entry.cpu_user_fraction,
        entry.cpu_system_fraction,
        entry.host_memory_total_bytes,
        entry.host_memory_available_bytes,
        entry.host_memory_free_bytes,
        tracked_bytes,
    ]
    .iter()
    .any(Option::is_none);
    entry.available = entry.cpu_user_fraction.is_some()
        || entry.cpu_system_fraction.is_some()
        || entry.host_memory_total_bytes.is_some()
        || tracked_bytes.is_some();
    let name = culprit_core::message!("provider.yugabyte.resources.root_tracker");
    entry.process_memory = Some(ProcessMemory {
        name: culprit_core::LocalizedText::new(name),
        tracked_bytes,
        hard_limit: limit(row.hard_limit.as_deref(), partial),
        soft_limit: limit(row.soft_limit.as_deref(), partial),
    });
    entry
}

fn native_measurements(
    row: Option<&NativeResources>,
    node: &NodeResource,
) -> Result<culprit_core::telemetry::NativeCounterSet> {
    use culprit_core::{MeasurementScope, telemetry::*};
    let mut counters = vec![];
    let source = "yb_servers_metrics";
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
                        let value = Counter::parse(declared.ok_or_else(crate::native::invalid)?)?.get();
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_resource_values_stay_unknown_and_unlimited_is_not_zero_or_missing() {
        let mut partial = false;
        assert_eq!(limit(Some("-1"), &mut partial), Some(MemoryLimit::Unlimited));
        assert_eq!(limit(Some("0"), &mut partial), Some(MemoryLimit::Bytes(0.0)));
        assert!(!partial);
        assert_eq!(limit(None, &mut partial), None);
        assert!(partial);
    }
}
