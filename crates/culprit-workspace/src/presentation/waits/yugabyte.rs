//! Publish shared cluster evidence through the admitted report's owner.

use std::{collections::BTreeMap, fmt::Write};

use culprit_core::{ResolvedSnapshot, SnapshotDraft, facts::yugabyte, source_id};
use culprit_model::{format, t, wire_name};
use culprit_portable_roster::engine_ids;
use culprit_yugabyte_portable::reports::{NodeResource, NodeResources, QueryTermination, TerminationHistory};
use serde_json::{Value, json};

const DISPLAY_ROWS: usize = 12;

enum Source<'a, T> {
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
    nodes: Source<'a, NodeResources>,
    terminations: Source<'a, TerminationHistory>,
    activity_unavailable: Option<String>,
}

impl<'a> ClusterWaits<'a> {
    pub fn from_snapshot(snapshot: &ResolvedSnapshot<'a>) -> Self {
        if snapshot.engine().id() != engine_ids::YUGABYTE {
            return Self { nodes: Source::Missing, terminations: Source::Missing, activity_unavailable: None };
        }
        let wire = snapshot.wire();
        Self {
            nodes: select(wire, yugabyte::node_resources(wire), source_id::DOCDB_NODE_RESOURCES),
            terminations: select(wire, yugabyte::termination_history(wire), source_id::DOCDB_TERMINATIONS),
            activity_unavailable: wire.source_problem(&[source_id::DOCDB_ACTIVITY_HISTORY]),
        }
    }

    pub(super) fn activity_unavailable(&self) -> Option<&str> {
        self.activity_unavailable.as_deref()
    }

    pub fn termination_text(&self) -> String {
        let mut text = String::new();
        if let Source::Measured(history) = &self.terminations {
            let n = history.events.len();
            writeln!(
                text,
                "\n{}",
                t!("cli.waits.terminations", source = &history.source, n = n, count = n.to_string())
            )
            .expect("writing to a String");
            writeln!(
                text,
                "{} {}. {}",
                t!("cli.waits.requested", from = &history.requested_start, to = &history.requested_end),
                history.visibility,
                if history.partial { t!("cli.waits.partial") } else { String::new() }
            )
            .expect("writing to a String");
            for event in shown_terminations(history) {
                let node = event.node.clone().unwrap_or_else(|| t!("cli.unknown"));
                let query = event.query_id.clone().unwrap_or_else(|| t!("cli.waits.unresolved"));
                writeln!(
                    text,
                    "  {} · {} · {} · {}",
                    event.ended_at,
                    event.reason.label(),
                    t!("cli.waits.node", node = node),
                    t!("cli.waits.query", id = query)
                )
                .expect("writing to a String");
            }
            if shown_terminations(history).count() < history.events.len() {
                writeln!(text, "  {}", t!("cli.waits.first_records")).expect("writing to a String");
            }
            for note in &history.notes {
                writeln!(text, "  {note}").expect("writing to a String");
            }
        } else if let Source::Unavailable(reason) = &self.terminations {
            writeln!(text, "{}", t!("cli.waits.terminations_unavailable", reason = reason))
                .expect("writing to a String");
        }
        text
    }

    pub fn node_resources_text(&self) -> String {
        let mut text = String::new();
        if let Source::Measured(resources) = &self.nodes {
            writeln!(
                text,
                "\n{}",
                t!(
                    "cli.waits.node_resources",
                    source = &resources.source,
                    from = &resources.observed_from,
                    to = &resources.observed_until
                )
            )
            .expect("writing to a String");
            let limit = |limit: Option<culprit_yugabyte_portable::reports::MemoryLimit>| match limit {
                Some(culprit_yugabyte_portable::reports::MemoryLimit::Unlimited) => t!("cli.waits.unlimited"),
                Some(culprit_yugabyte_portable::reports::MemoryLimit::Bytes(n)) => format::bytes(n),
                None => t!("cli.unknown"),
            };
            for node in shown_nodes(resources) {
                if !node.available {
                    writeln!(text, "  {}: {}", node.node, t!("cli.waits.node_unavailable"))
                        .expect("writing to a String");
                    continue;
                }
                let unknown = || t!("cli.unknown");
                let host = t!(
                    "cli.waits.host",
                    user = node.cpu_user_fraction.map_or_else(unknown, format::percent),
                    system = node.cpu_system_fraction.map_or_else(unknown, format::percent),
                    available = node.host_memory_available_bytes.map_or_else(unknown, format::bytes),
                    total = node.host_memory_total_bytes.map_or_else(unknown, format::bytes)
                );
                writeln!(text, "  {}: {host}", node.node).expect("writing to a String");
                if let Some(memory) = &node.process_memory {
                    let tracked = t!(
                        "cli.waits.process_memory",
                        tracked = memory.tracked_bytes.map_or_else(unknown, format::bytes),
                        soft = limit(memory.soft_limit),
                        hard = limit(memory.hard_limit)
                    );
                    writeln!(text, "    {}: {tracked}", memory.name).expect("writing to a String");
                }
            }
            if shown_nodes(resources).count() < resources.nodes.len() {
                writeln!(text, "  {}", t!("cli.waits.first_nodes")).expect("writing to a String");
            }
            if resources.partial {
                writeln!(text, "  {}", t!("cli.waits.resources_partial")).expect("writing to a String");
            }
            for note in &resources.notes {
                writeln!(text, "  {note}").expect("writing to a String");
            }
        } else if let Source::Unavailable(reason) = &self.nodes {
            writeln!(text, "{}", t!("cli.waits.resources_unavailable", reason = reason)).expect("writing to a String");
        }
        text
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
fn shown_nodes(resources: &NodeResources) -> impl Iterator<Item = &NodeResource> {
    resources
        .nodes
        .iter()
        .filter(|node| !node.available)
        .chain(resources.nodes.iter().filter(|node| node.available))
        .take(DISPLAY_ROWS)
}

fn shown_terminations(history: &TerminationHistory) -> impl Iterator<Item = &QueryTermination> {
    history.events.iter().take(DISPLAY_ROWS)
}
