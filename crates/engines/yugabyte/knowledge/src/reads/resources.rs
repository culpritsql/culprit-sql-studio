//! Shared host and TServer measurements. Never substitute them for database-specific pressure or RSS.
use crate::reads::global;
use crate::{
    DocdbRead, YugabyteRow,
    docdb::{NodeId, clock_sql, resources_sql},
    operational::decode_node_resource_counters,
};
use culprit_model::{Coverage, Error, ErrorCode, LocalizedText, Result, message};
use culprit_protocol::text_query::NoticeRead;
#[cfg(test)]
use culprit_yugabyte_portable::reports::MemoryLimit;
use culprit_yugabyte_portable::reports::{NodeResource, NodeResources};
use std::collections::BTreeMap;

const MAX_NODES: usize = 1000;

pub(super) async fn collect(
    driver: &impl super::ScanDriver,
    session: &mut impl NoticeRead,
    coverage: &mut Coverage,
) -> Option<NodeResources> {
    let result = driver.observe_substep(read_from(session, MAX_NODES)).await;
    let data = coverage.read(&DocdbRead::NodeResources.source(), result)?;
    coverage.completed(&DocdbRead::NodeResources.source(), data.nodes.len());
    if data.partial {
        coverage.partial(&DocdbRead::NodeResources.source(), message!("provider.yugabyte.coverage.resources_partial"));
    }
    Some(data)
}

async fn clock(session: &mut impl NoticeRead) -> Result<String> {
    session
        .query(&clock_sql(), 2)
        .await?
        .into_iter()
        .next()
        .map(|r| r.string("at"))
        .filter(|s| culprit_model::format::epoch_seconds(s).is_some())
        .ok_or_else(|| Error::invalid(message!("provider.yugabyte.error.invalid_resource_time")))
}

pub(crate) struct ResourceReading {
    pub view: NodeResources,
    pub counters: Vec<culprit_model::native_counters::NativeCounterSet>,
}
pub async fn read_from(session: &mut impl NoticeRead, maximum: usize) -> Result<NodeResources> {
    Ok(read_native(session, maximum).await?.view)
}
pub(crate) async fn read_native(session: &mut impl NoticeRead, maximum: usize) -> Result<ResourceReading> {
    let maximum = maximum.clamp(1, MAX_NODES);
    let notices = session.notices();
    let before = Ok::<_, culprit_model::Error>(global::nodes_from(session).await?);
    let observed_from = clock(session).await?;
    // The native function fans out independently of global-view configuration. Project only known scalars;
    // do not transfer the full JSON object, node addresses or free-form RPC errors.
    let sql = resources_sql(maximum as u32);
    let rows = session.query(&sql, maximum + 1).await.map_err(|error| {
        if error.code == ErrorCode::PermissionDenied {
            error.with_hint(message!("provider.yugabyte.error.resources_privilege_hint"))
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
        culprit_model::format::epoch_seconds(&observed_until) < culprit_model::format::epoch_seconds(&observed_from);
    let mut nodes = BTreeMap::new();
    let mut native = BTreeMap::new();
    for row in rows {
        let decoded = DocdbRead::NodeResources.decode(|name| row.value(name));
        let (node, entry) = match decoded {
            Ok(YugabyteRow::NodeResources(point)) => {
                let node = point.uuid.as_str().to_owned();
                let entry = crate::evidence::project_resources(&point, &mut partial);
                native.insert(node.clone(), decode_node_resource_counters(Some(&point), &entry)?);
                (node, entry)
            }
            _ => {
                partial = true;
                let Some(node) = row.text("uuid").and_then(|id| NodeId::parse(&id).ok()) else { continue };
                let node: String = node.into();
                native.remove(&node);
                (node.clone(), crate::evidence::unavailable_node(node))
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
                nodes.entry(node.clone()).or_insert_with(|| crate::evidence::unavailable_node(node.clone()));
            }
            Some(a.len())
        }
        _ => {
            partial = true;
            None
        }
    };
    let nodes = nodes.into_values().collect();
    let view = NodeResources { nodes_expected, partial, ..reading(observed_from, observed_until, nodes) };
    let counters = view
        .nodes
        .iter()
        .map(|node| native.remove(&node.node).map(Ok).unwrap_or_else(|| decode_node_resource_counters(None, node)))
        .collect::<Result<Vec<_>>>()?;
    Ok(ResourceReading { view, counters })
}

/// A reading with what holds for all of them. It knows of no node that is missing.
pub(crate) fn reading(observed_from: String, observed_until: String, nodes: Vec<NodeResource>) -> NodeResources {
    let notes = [
        message!("provider.yugabyte.resources.shared"),
        message!("provider.yugabyte.resources.cpu"),
        message!("provider.yugabyte.resources.memory"),
    ];
    NodeResources {
        source: LocalizedText::new(message!("provider.yugabyte.resources.source")),
        observed_from,
        observed_until,
        nodes_expected: None,
        partial: false,
        notes: notes.map(LocalizedText::new).into(),
        nodes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_resource_values_stay_unknown_and_unlimited_is_not_zero_or_missing() {
        let mut partial = false;
        assert_eq!(crate::evidence::memory_limit(Some("-1"), &mut partial), Some(MemoryLimit::Unlimited));
        assert_eq!(crate::evidence::memory_limit(Some("0"), &mut partial), Some(MemoryLimit::Bytes(0.0)));
        assert!(!partial);
        assert_eq!(crate::evidence::memory_limit(None, &mut partial), None);
        assert!(partial);
    }
}
