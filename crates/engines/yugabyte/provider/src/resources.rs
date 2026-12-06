//! Shared host and TServer measurements. Never substitute them for database-specific pressure or RSS.
use crate::global;
use culprit_model::{Coverage, Error, ErrorCode, Result};
#[cfg(any(test, feature = "native-test-support"))]
use culprit_pgwire::ObservedSession;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_pgwire_host::BorrowedRead;
use culprit_pgwire_host::NoticeRead;
#[cfg(test)]
use culprit_yugabyte_knowledge::evidence::MemoryLimit;
use culprit_yugabyte_knowledge::evidence::NodeResources;
use culprit_yugabyte_knowledge::{
    DocdbRead, YugabyteRow,
    docdb::{NodeId, clock_sql, resources_sql},
    operational::decode_node_resource_counters,
};
use std::collections::BTreeMap;

const MAX_NODES: usize = 1000;

pub(crate) async fn collect(session: &mut impl NoticeRead, coverage: &mut Coverage) -> Option<NodeResources> {
    let result =
        crate::read::substep_deadline(culprit_model::limits::OBSERVE_TIMEOUT, read_from(session, MAX_NODES)).await;
    let data = coverage.read(&DocdbRead::NodeResources.source(), result)?;
    coverage.completed(&DocdbRead::NodeResources.source(), data.nodes.len());
    if data.partial {
        coverage.partial(
            &DocdbRead::NodeResources.source(),
            culprit_model::message!("provider.yugabyte.coverage.resources_partial"),
        );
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
        .ok_or_else(|| Error::invalid(culprit_model::message!("provider.yugabyte.error.invalid_resource_time")))
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn read(session: &ObservedSession, maximum: usize) -> Result<NodeResources> {
    read_from(&mut BorrowedRead::new(session), maximum).await
}
pub(crate) struct ResourceReading {
    pub view: NodeResources,
    pub counters: Vec<culprit_model::native_counters::NativeCounterSet>,
}
pub(crate) async fn read_from(session: &mut impl NoticeRead, maximum: usize) -> Result<NodeResources> {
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
            error.with_hint(culprit_model::message!("provider.yugabyte.error.resources_privilege_hint"))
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
                let entry = culprit_yugabyte_knowledge::evidence::project_resources(&point, &mut partial);
                native.insert(node.clone(), decode_node_resource_counters(Some(&point), &entry)?);
                (node, entry)
            }
            _ => {
                partial = true;
                let Some(node) = row.text("uuid").and_then(|id| NodeId::parse(&id).ok()) else { continue };
                let node: String = node.into();
                native.remove(&node);
                (node.clone(), culprit_yugabyte_knowledge::evidence::unavailable_node(node))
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
                nodes
                    .entry(node.clone())
                    .or_insert_with(|| culprit_yugabyte_knowledge::evidence::unavailable_node(node.clone()));
            }
            Some(a.len())
        }
        _ => {
            partial = true;
            None
        }
    };
    let notes = vec![
        culprit_model::message!("provider.yugabyte.resources.shared"),
        culprit_model::message!("provider.yugabyte.resources.cpu"),
        culprit_model::message!("provider.yugabyte.resources.memory"),
    ];
    let source_message = culprit_model::message!("provider.yugabyte.resources.source");
    let view = NodeResources {
        source: culprit_model::LocalizedText::new(source_message),
        observed_from,
        observed_until,
        nodes_expected,
        partial,
        notes: notes.into_iter().map(culprit_model::LocalizedText::new).collect(),
        nodes: nodes.into_values().collect(),
    };
    let counters = view
        .nodes
        .iter()
        .map(|node| native.remove(&node.node).map(Ok).unwrap_or_else(|| decode_node_resource_counters(None, node)))
        .collect::<Result<Vec<_>>>()?;
    Ok(ResourceReading { view, counters })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_resource_values_stay_unknown_and_unlimited_is_not_zero_or_missing() {
        let mut partial = false;
        assert_eq!(
            culprit_yugabyte_knowledge::evidence::memory_limit(Some("-1"), &mut partial),
            Some(MemoryLimit::Unlimited)
        );
        assert_eq!(
            culprit_yugabyte_knowledge::evidence::memory_limit(Some("0"), &mut partial),
            Some(MemoryLimit::Bytes(0.0))
        );
        assert!(!partial);
        assert_eq!(culprit_yugabyte_knowledge::evidence::memory_limit(None, &mut partial), None);
        assert!(partial);
    }
}
