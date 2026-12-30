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

/// One statement lists all nodes, and the node that answers asks the others for it whatever the limit is. So this isn't the
/// limit of a read that asks each node itself.
pub(crate) const MAX_NODES: usize = 1000;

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
    let before = global::at_most(session, maximum).await?;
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
    let after = global::at_most(session, maximum).await;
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
    let nodes_expected = match after {
        Ok(after) if after == before => {
            partial |= before.len() != nodes.len() || nodes.keys().any(|n| !before.contains(n));
            for node in &before {
                if nodes.len() >= maximum {
                    break;
                }
                nodes.entry(node.clone()).or_insert_with(|| crate::evidence::unavailable_node(node.clone()));
            }
            Some(before.len())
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
    use crate::reads::fixture::{NOW, Reader, row};
    use culprit_protocol::text_query::Row;

    fn ids(nodes: std::ops::RangeInclusive<usize>) -> Vec<String> {
        nodes.map(|nth| format!("{nth:032x}")).collect()
    }

    fn inventory(ids: &[String]) -> culprit_model::Result<Vec<Row>> {
        Ok(ids.iter().map(|id| row(&[("node", Some(id))])).collect())
    }

    /// What a node says about itself, with so many of its 1,000 bytes in use.
    fn measured(id: &str, tracked: &str) -> Row {
        let known = [("cpu_user", "0.1"), ("cpu_system", "0.1"), ("total", "4000"), ("available", "2000")];
        let memory = [("free", "1000"), ("tracked", tracked), ("hard_limit", "1000"), ("soft_limit", "850")];
        let named = [("uuid", id), ("status", "OK")];
        let fields = [&named[..], &known, &memory].concat();
        row(&fields.iter().map(|(name, value)| (*name, Some(*value))).collect::<Vec<_>>())
    }

    /// The cluster has these nodes before and after the question, and these ones answer it.
    fn cluster(nodes: &[String], answers: Vec<Row>) -> Reader {
        let clock = || Ok(vec![row(&[("at", Some(NOW))])]);
        let replies = [inventory(nodes), clock(), Ok(answers), clock(), inventory(nodes)];
        Reader { replies: replies.into(), ..Default::default() }
    }

    /// A read that asks each node stops at 16. This one asks the cluster once, so the full node of a large one is listed.
    #[tokio::test]
    async fn a_cluster_with_more_nodes_than_a_read_may_ask_still_lists_the_one_without_memory() {
        let ids = ids(1..=40);
        let answers = ids.iter().map(|id| measured(id, if *id == ids[39] { "1000" } else { "10" })).collect();
        let reading = read_native(&mut cluster(&ids, answers), 1_000).await.unwrap();
        assert_eq!(
            (reading.view.nodes.len(), reading.view.nodes_expected, reading.view.partial),
            (40, Some(40), false)
        );
        let full =
            reading.view.nodes.iter().filter(|node| {
                node.process_memory.as_ref().is_some_and(|memory| memory.tracked_bytes == Some(1_000.0))
            });
        assert_eq!(full.count(), 1);
        let mut small = Reader { replies: [inventory(&ids)].into(), ..Default::default() };
        assert!(global::nodes_from(&mut small).await.is_err());
    }

    /// A node that says nothing can be the one in trouble. The number of answers alone doesn't show it: a node that just
    /// left the cluster can still answer in its place.
    #[tokio::test]
    async fn an_answer_without_one_of_the_nodes_is_only_a_part() {
        let known = ids(1..=3);
        for (answering, listed, partial) in
            [(ids(1..=3), 3, false), (ids(1..=2), 3, true), (ids(2..=4), 4, true), (ids(1..=4), 4, true)]
        {
            let answers = answering.iter().map(|id| measured(id, "10")).collect();
            let view = read_native(&mut cluster(&known, answers), 1_000).await.unwrap().view;
            assert_eq!(
                (view.nodes.len(), view.nodes_expected, view.partial),
                (listed, Some(3), partial),
                "{answering:?}"
            );
            assert!(known.iter().all(|id| view.nodes.iter().any(|node| node.node == *id)), "each known node has a row");
        }
    }

    /// The largest cluster that one read lists. With more nodes it says so, because nobody would know which ones are missing.
    #[tokio::test]
    async fn a_thousand_nodes_are_listed_and_one_more_is_refused() {
        let ids = ids(1..=1_001);
        let answers = ids[..1_000].iter().map(|id| measured(id, "10")).collect();
        let view = read_native(&mut cluster(&ids[..1_000], answers), usize::MAX).await.unwrap().view;
        assert_eq!((view.nodes.len(), view.partial), (1_000, false));
        let refused = read_native(&mut cluster(&ids, vec![]), usize::MAX).await.err().unwrap();
        assert_eq!(refused.code, culprit_protocol::CollectionStop::RowLimit.error().code);
    }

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
