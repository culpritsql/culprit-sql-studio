//! Publish shared cluster evidence through the admitted report's owner.

use std::collections::BTreeMap;

use culprit_core::{
    NodeResource, NodeResources, QueryTermination, ResolvedSnapshot, SnapshotDraft, TerminationHistory, engine_ids,
    facts::yugabyte, source_id, wire_name,
};
use serde_json::{Value, json};

const DISPLAY_ROWS: usize = 12;

pub enum Source<'a, T> {
    Measured(&'a T),
    Unavailable(String),
    Missing,
}

fn select<'a, T>(snapshot: &'a SnapshotDraft, value: Option<&'a T>, source: &str) -> Source<'a, T> {
    match (value, snapshot.source_problem(&[source])) {
        (Some(value), _) => Source::Measured(value),
        (None, Some(reason)) => Source::Unavailable(reason),
        (None, None) => Source::Missing,
    }
}

pub struct ClusterWaits<'a> {
    pub nodes: Source<'a, NodeResources>,
    pub terminations: Source<'a, TerminationHistory>,
}

impl<'a> ClusterWaits<'a> {
    pub fn from_snapshot(snapshot: &ResolvedSnapshot<'a>) -> Self {
        if snapshot.engine().id() != engine_ids::YUGABYTE {
            return Self { nodes: Source::Missing, terminations: Source::Missing };
        }
        let wire = snapshot.wire();
        Self {
            nodes: select(wire, yugabyte::node_resources(wire), source_id::DOCDB_NODE_RESOURCES),
            terminations: select(wire, yugabyte::termination_history(wire), source_id::DOCDB_TERMINATIONS),
        }
    }

    pub fn write_json(&self, output: &mut Value) {
        match &self.nodes {
            Source::Measured(resources) => {
                let nodes = shown_nodes(resources).collect::<Vec<_>>();
                output["node_resources"] = json!({
                    "source": resources.source, "observed_from": resources.observed_from,
                    "observed_until": resources.observed_until, "nodes_expected": resources.nodes_expected,
                    "nodes_retained": resources.nodes.len(),
                    "nodes_available": resources.nodes.iter().filter(|node| node.available).count(),
                    "nodes_presented": nodes.len(), "partial": resources.partial, "notes": resources.notes,
                    "nodes": nodes,
                });
            }
            Source::Unavailable(reason) => output["node_resources_unavailable"] = json!(reason),
            Source::Missing => {}
        }
        match &self.terminations {
            Source::Measured(history) => {
                let mut by_reason = BTreeMap::new();
                for event in &history.events {
                    *by_reason.entry(wire_name(&event.reason)).or_insert(0usize) += 1;
                }
                output["terminations"] = json!({
                    "source": history.source, "requested_start": history.requested_start,
                    "requested_end": history.requested_end, "scope": history.scope, "nodes": history.nodes,
                    "visibility": history.visibility, "partial": history.partial, "notes": history.notes,
                    "records_retained": history.events.len(), "by_reason": by_reason,
                    "events": shown_terminations(history).collect::<Vec<_>>(),
                });
            }
            Source::Unavailable(reason) => output["terminations_unavailable"] = json!(reason),
            Source::Missing => {}
        }
    }
}

/// Keep unavailable nodes visible even when the retained inventory exceeds the display bound.
pub fn shown_nodes(resources: &NodeResources) -> impl Iterator<Item = &NodeResource> {
    resources
        .nodes
        .iter()
        .filter(|node| !node.available)
        .chain(resources.nodes.iter().filter(|node| node.available))
        .take(DISPLAY_ROWS)
}

pub fn shown_terminations(history: &TerminationHistory) -> impl Iterator<Item = &QueryTermination> {
    history.events.iter().take(DISPLAY_ROWS)
}
