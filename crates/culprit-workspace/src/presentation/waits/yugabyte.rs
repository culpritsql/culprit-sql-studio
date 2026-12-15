//! Publish shared cluster evidence through the admitted report's owner.

use std::fmt::Write;

use culprit_core::{
    ResolvedSnapshot,
    facts::yugabyte::{ClusterWaitsData, ClusterWaitsSource, cluster_waits},
};
use culprit_model::{format, t};
use serde_json::{Value, json};

pub struct ClusterWaits<'a>(ClusterWaitsData<'a>);

impl<'a> ClusterWaits<'a> {
    pub fn from_snapshot(snapshot: &ResolvedSnapshot<'a>) -> Self {
        Self(cluster_waits(snapshot))
    }

    pub(super) fn activity_unavailable(&self) -> Option<&str> {
        self.0.activity_unavailable.as_deref()
    }

    pub fn termination_text(&self) -> String {
        let mut text = String::new();
        if let ClusterWaitsSource::Measured(history) = &self.0.terminations {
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
            for event in history.shown_events() {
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
            if history.shown_events().count() < history.events.len() {
                writeln!(text, "  {}", t!("cli.waits.first_records")).expect("writing to a String");
            }
            for note in &history.notes {
                writeln!(text, "  {note}").expect("writing to a String");
            }
        } else if let ClusterWaitsSource::Unavailable(reason) = &self.0.terminations {
            writeln!(text, "{}", t!("cli.waits.terminations_unavailable", reason = reason))
                .expect("writing to a String");
        }
        text
    }

    pub fn node_resources_text(&self) -> String {
        let mut text = String::new();
        if let ClusterWaitsSource::Measured(resources) = &self.0.nodes {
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
            for node in resources.shown_nodes() {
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
            if resources.shown_nodes().count() < resources.nodes.len() {
                writeln!(text, "  {}", t!("cli.waits.first_nodes")).expect("writing to a String");
            }
            if resources.partial {
                writeln!(text, "  {}", t!("cli.waits.resources_partial")).expect("writing to a String");
            }
            for note in &resources.notes {
                writeln!(text, "  {note}").expect("writing to a String");
            }
        } else if let ClusterWaitsSource::Unavailable(reason) = &self.0.nodes {
            writeln!(text, "{}", t!("cli.waits.resources_unavailable", reason = reason)).expect("writing to a String");
        }
        text
    }

    pub fn write_json(&self, output: &mut Value) {
        match &self.0.nodes {
            ClusterWaitsSource::Measured(resources) => {
                output["node_resources"] = json!(resources.summary());
            }
            ClusterWaitsSource::Unavailable(reason) => output["node_resources_unavailable"] = json!(reason),
            ClusterWaitsSource::Missing => {}
        }
        match &self.0.terminations {
            ClusterWaitsSource::Measured(history) => {
                output["terminations"] = json!(history.summary());
            }
            ClusterWaitsSource::Unavailable(reason) => output["terminations_unavailable"] = json!(reason),
            ClusterWaitsSource::Missing => {}
        }
    }
}
