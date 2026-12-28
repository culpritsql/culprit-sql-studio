//! What YugabyteDB recorded beside its waits: how statements ended, and what the shared nodes had left.

use crate::{
    evidence::{
        rows::FactIn,
        scan::{self, OwnScan},
    },
    scan_sources::{ACTIVITY_HISTORY, NODE_RESOURCES, TERMINATIONS},
};
use culprit_check_kit::{
    evidence::requirements::ScanEvidenceSource,
    own_waits::{BesideWaits, OwnWaits},
};
use culprit_model::{coverage::source_problem, format, t, waits::ActivityHistory};
use culprit_protocol::own_scan::RowOf;
use culprit_yugabyte_portable::reports::{MemoryLimit, NodeResources, TerminationHistory};
use serde_json::{Value, json};
use std::fmt::Write;

impl<Scan: OwnScan + ScanEvidenceSource, Report> OwnWaits<Scan, Report> for FactIn<RowOf<Scan>> {
    fn activity(scan: &Scan) -> Option<&ActivityHistory> {
        scan::activity_history(scan)
    }

    fn beside(scan: &Scan) -> BesideWaits {
        let problem = |source: &str| source_problem(scan.sources(), &[source]);
        let nodes = Read::of(scan::node_resources(scan), problem(NODE_RESOURCES.name));
        let endings = Read::of(scan::termination_history(scan), problem(TERMINATIONS.name));
        let fields = [
            nodes.field("node_resources", "node_resources_unavailable", |nodes| json!(nodes.summary())),
            endings.field("terminations", "terminations_unavailable", |history| json!(history.summary())),
        ];
        BesideWaits {
            activity_unavailable: problem(ACTIVITY_HISTORY.name),
            endings: endings
                .text(terminations, |reason| t!("waits.yugabyte.terminations_unavailable", reason = reason)),
            machines: nodes.text(node_resources, |reason| t!("waits.yugabyte.resources_unavailable", reason = reason)),
            fields: fields.into_iter().flatten().collect(),
        }
    }
}

/// A scan that never asked says nothing. One that asked in vain says why.
enum Read<'a, T> {
    Measured(&'a T),
    Unavailable(String),
    Missing,
}

impl<'a, T> Read<'a, T> {
    fn of(value: Option<&'a T>, problem: Option<String>) -> Self {
        match (value, problem) {
            (Some(value), _) => Self::Measured(value),
            (None, Some(reason)) => Self::Unavailable(reason),
            (None, None) => Self::Missing,
        }
    }

    fn text(&self, measured: impl FnOnce(&T) -> String, unavailable: impl FnOnce(&str) -> String) -> String {
        match self {
            Self::Measured(value) => measured(value),
            Self::Unavailable(reason) => format!("{}\n", unavailable(reason)),
            Self::Missing => String::new(),
        }
    }

    fn field(
        &self,
        name: &'static str,
        unavailable: &'static str,
        measured: impl FnOnce(&T) -> Value,
    ) -> Option<(&'static str, Value)> {
        match self {
            Self::Measured(value) => Some((name, measured(value))),
            Self::Unavailable(reason) => Some((unavailable, json!(reason))),
            Self::Missing => None,
        }
    }
}

fn unknown() -> String {
    t!("view.dashboard.unknown")
}

fn terminations(history: &TerminationHistory) -> String {
    let mut text = String::new();
    let n = history.events.len();
    writeln!(text, "\n{}", t!("waits.yugabyte.terminations", source = &history.source, n = n, count = n.to_string()))
        .expect("writing to a String");
    writeln!(
        text,
        "{} {}. {}",
        t!("waits.yugabyte.requested", from = &history.requested_start, to = &history.requested_end),
        history.visibility,
        if history.partial { t!("waits.yugabyte.partial") } else { String::new() }
    )
    .expect("writing to a String");
    for event in history.shown_events() {
        let node = event.node.clone().unwrap_or_else(unknown);
        let query = event.query_id.clone().unwrap_or_else(|| t!("waits.yugabyte.unresolved"));
        writeln!(
            text,
            "  {} · {} · {} · {}",
            event.ended_at,
            event.reason.label(),
            t!("waits.yugabyte.node", node = node),
            t!("waits.yugabyte.query", id = query)
        )
        .expect("writing to a String");
    }
    if history.shown_events().count() < history.events.len() {
        writeln!(text, "  {}", t!("waits.yugabyte.first_records")).expect("writing to a String");
    }
    for note in &history.notes {
        writeln!(text, "  {note}").expect("writing to a String");
    }
    text
}

pub(crate) fn node_resources(resources: &NodeResources) -> String {
    let mut text = String::new();
    writeln!(
        text,
        "\n{}",
        t!(
            "waits.yugabyte.node_resources",
            source = &resources.source,
            from = &resources.observed_from,
            to = &resources.observed_until
        )
    )
    .expect("writing to a String");
    let limit = |limit: Option<MemoryLimit>| match limit {
        Some(MemoryLimit::Unlimited) => t!("waits.yugabyte.unlimited"),
        Some(MemoryLimit::Bytes(n)) => format::bytes(n),
        None => unknown(),
    };
    for node in resources.shown_nodes() {
        if !node.available {
            writeln!(text, "  {}: {}", node.node, t!("waits.yugabyte.node_unavailable")).expect("writing to a String");
            continue;
        }
        let host = t!(
            "waits.yugabyte.host",
            user = node.cpu_user_fraction.map_or_else(unknown, format::percent),
            system = node.cpu_system_fraction.map_or_else(unknown, format::percent),
            available = node.host_memory_available_bytes.map_or_else(unknown, format::bytes),
            total = node.host_memory_total_bytes.map_or_else(unknown, format::bytes)
        );
        writeln!(text, "  {}: {host}", node.node).expect("writing to a String");
        if let Some(memory) = &node.process_memory {
            let tracked = t!(
                "waits.yugabyte.process_memory",
                tracked = memory.tracked_bytes.map_or_else(unknown, format::bytes),
                soft = limit(memory.soft_limit),
                hard = limit(memory.hard_limit)
            );
            writeln!(text, "    {}: {tracked}", memory.name).expect("writing to a String");
        }
    }
    if resources.shown_nodes().count() < resources.nodes.len() {
        writeln!(text, "  {}", t!("waits.yugabyte.first_nodes")).expect("writing to a String");
    }
    if resources.partial {
        writeln!(text, "  {}", t!("waits.yugabyte.resources_partial")).expect("writing to a String");
    }
    for note in &resources.notes {
        writeln!(text, "  {note}").expect("writing to a String");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evidence::unavailable_node,
        operational_fixture::{FROM, NODE, UNTIL},
        reads,
    };
    use culprit_yugabyte_portable::reports::{
        CLUSTER_WAITS_DISPLAY_ROWS as LIMIT, QueryTermination, TerminationReason,
    };

    #[test]
    fn a_summary_says_that_it_omitted_rows_only_when_the_saved_list_exceeds_the_display_limit() {
        for count in [LIMIT, LIMIT + 1] {
            let nodes = (0..count).map(|id| unavailable_node(format!("{:032x}", id + 1))).collect();
            let resources = reads::resources::reading(FROM.into(), UNTIL.into(), nodes);
            let events = (0..count)
                .map(|id| QueryTermination {
                    node: Some(NODE.into()),
                    query_id: Some((id + 100).to_string()),
                    started_at: None,
                    ended_at: FROM.into(),
                    reason: TerminationReason::Sigkill,
                })
                .collect();
            let history = reads::terminations::saved(NODE, FROM, true, false, events).unwrap();
            assert_eq!(node_resources(&resources).contains(&t!("waits.yugabyte.first_nodes")), count > LIMIT);
            assert_eq!(terminations(&history).contains(&t!("waits.yugabyte.first_records")), count > LIMIT);
        }
    }
}
