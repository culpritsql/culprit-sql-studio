//! What the nodes had left, for somebody who looks back.

use crate::{
    evidence::{YB_SERVERS_METRICS_SOURCE, YugabyteFact},
    saved_nodes::SavedNodes,
};
use culprit_check_kit::own_machines::{HadLeft, MOST_MACHINES, Machine, OwnMachines};
use culprit_model::{
    Result,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    own_rows::RowSource,
    saved_scan::{SavedCapture, SavedRow},
};
use culprit_yugabyte_portable::reports::{MemoryLimit, NodeResource, NodeResources};
use std::collections::BTreeMap;

impl<Read> OwnMachines for YugabyteFact<Read> {
    const SOURCE: &'static str = YB_SERVERS_METRICS_SOURCE;

    fn over_time(facts: &[&Self]) -> Vec<Message> {
        let readings: Vec<_> = facts.iter().filter_map(|fact| fact.node_resources()).collect();
        let (Some(first), Some(last)) = (readings.first(), readings.last()) else { return Vec::new() };
        let mut said = vec![message!(
            "machines.yugabyte.period",
            n = readings.len(),
            count = MessageValue::Count(readings.len() as f64),
            from = at(&first.observed_from),
            until = at(&last.observed_until),
        )];
        let mut nodes = BTreeMap::<&str, Least>::new();
        for reading in &readings {
            for node in &reading.nodes {
                nodes.entry(&node.node).or_default().see(node, &reading.observed_until);
            }
        }
        said.extend(nodes.into_iter().map(|(node, least)| least.message(node)));
        said.extend(unread(&readings));
        said
    }

    fn had_left<Source: RowSource<Row>, Row: SavedRow>(
        capture: &SavedCapture<'_, Self, Source, Row>,
    ) -> Result<Option<HadLeft>> {
        Ok(SavedNodes::of(capture)?.map(at_one_moment))
    }
}

fn at_one_moment(read: SavedNodes<'_>) -> HadLeft {
    let when = read.observed_until;
    let is_empty = read.nodes.is_empty();
    let (mut machines, mut silent) = (Vec::new(), Vec::new());
    for (position, node) in read.nodes {
        match described(&node, when) {
            Some((share, said)) => {
                let label = message!("machines.yugabyte.moment.row", node = &node.node);
                machines.push((share, Machine { position, label, said }));
            }
            None => silent.push(node.node),
        }
    }
    machines.sort_by(|(one, _), (other, _)| one.total_cmp(other));
    let more = machines.len().saturating_sub(MOST_MACHINES);
    let others = message!("machines.yugabyte.moment.others", n = more, count = MessageValue::Count(more as f64));
    let because = |reason| {
        let lead = match is_empty {
            true => message!("machines.yugabyte.moment.unknown", at = at(when)),
            false => message!("machines.yugabyte.moment.partial", at = at(when)),
        };
        Message::paragraph(vec![lead, reason])
    };
    HadLeft {
        machines: machines.into_iter().take(MOST_MACHINES).map(|(_, machine)| machine).collect(),
        others: (more > 0).then_some(others),
        missing: read.missing.map(because).into_iter().chain(without_numbers(&silent, when)).collect(),
    }
}

fn without_numbers(silent: &[String], when: &str) -> Option<Message> {
    let named = &silent[..silent.len().min(MOST_MACHINES)];
    (!silent.is_empty()).then(|| {
        message!(
            "machines.yugabyte.moment.silent",
            n = silent.len(),
            count = MessageValue::Count(silent.len() as f64),
            at = at(when),
            nodes = MessageValue::names(named),
        )
    })
}

/// What a node had left, after the smallest share of anything that it had. `None` if it gave no numbers.
fn described(node: &NodeResource, when: &str) -> Option<(f64, Message)> {
    let node = Some(node).filter(|node| node.available)?;
    let (memory, cpu, process) = (host_memory(node), busy_cpu(node), process_memory(node));
    let available = |memory: &Memory| (MessageValue::Bytes(memory.bytes), MessageValue::Bytes(memory.total));
    let (name, at) = (&node.node, at(when));
    let said = match (&memory, cpu) {
        (Some((_, memory)), Some(busy)) => {
            let ((available, total), busy) = (available(memory), MessageValue::Percent(busy));
            message!(
                "machines.yugabyte.moment.memory_and_cpu",
                at = at,
                node = name,
                available = available,
                total = total,
                busy = busy,
            )
        }
        (Some((_, memory)), None) => {
            let (available, total) = available(memory);
            message!("machines.yugabyte.moment.memory", at = at, node = name, available = available, total = total)
        }
        (None, Some(busy)) => {
            message!("machines.yugabyte.moment.cpu", at = at, node = name, busy = MessageValue::Percent(busy))
        }
        (None, None) => return None,
    };
    let shares =
        [memory.map(|(share, _)| share), cpu.map(|busy| 1.0 - busy), process.as_ref().map(|(share, _)| *share)];
    let least = shares.into_iter().flatten().fold(f64::INFINITY, f64::min);
    let tserver = process.map(|(_, Memory { bytes, total })| {
        message!(
            "machines.yugabyte.moment.process",
            used = MessageValue::Bytes(bytes),
            limit = MessageValue::Bytes(total),
        )
    });
    Some((least, Message::paragraph([said].into_iter().chain(tserver).collect())))
}

/// The readings that found no node at all, with the reason of the last one.
fn unread(readings: &[&NodeResources]) -> Option<Message> {
    let empty = || readings.iter().filter(|reading| reading.nodes.is_empty());
    let last = empty().next_back()?;
    let times = empty().count();
    let said = message!(
        "machines.yugabyte.unread",
        n = times,
        count = MessageValue::Count(times as f64),
        at = at(&last.observed_until),
    );
    let reasons = last.notes.iter().map(culprit_model::LocalizedText::message);
    Some(Message::paragraph([said].into_iter().chain(reasons).collect()))
}

/// One measurement of a node, with the share that was still free and the time of the reading.
struct Left<'a, T> {
    share: f64,
    measured: T,
    at: &'a str,
}

/// The worst that was seen of one node. Each measurement has its own time.
#[derive(Default)]
struct Least<'a> {
    memory: Option<Left<'a, Memory>>,
    cpu: Option<Left<'a, f64>>,
    process: Option<Left<'a, Memory>>,
    unanswered: usize,
}

struct Memory {
    /// What was available on the host, or what a process used.
    bytes: f64,
    total: f64,
}

impl<'a> Least<'a> {
    fn see(&mut self, node: &NodeResource, at: &'a str) {
        if !node.available {
            self.unanswered += 1;
            return;
        }
        keep(&mut self.memory, host_memory(node), at);
        keep(&mut self.cpu, busy_cpu(node).map(|busy| (1.0 - busy, busy)), at);
        keep(&mut self.process, process_memory(node), at);
    }

    fn message(self, node: &str) -> Message {
        let mut said = vec![match self.memory {
            Some(Left { measured: Memory { bytes, total }, at: when, .. }) => message!(
                "machines.yugabyte.memory",
                node = node,
                at = at(when),
                available = MessageValue::Bytes(bytes),
                total = MessageValue::Bytes(total),
            ),
            None => message!("machines.yugabyte.memory_unknown", node = node),
        }];
        said.push(match self.cpu {
            Some(Left { measured, at: when, .. }) => {
                message!("machines.yugabyte.cpu", at = at(when), busy = MessageValue::Percent(measured))
            }
            None => message!("machines.yugabyte.cpu_unknown"),
        });
        said.extend(self.process.map(|Left { measured: Memory { bytes, total }, at: when, .. }| {
            message!(
                "machines.yugabyte.process",
                at = at(when),
                used = MessageValue::Bytes(bytes),
                limit = MessageValue::Bytes(total),
            )
        }));
        if self.unanswered > 0 {
            let count = MessageValue::Count(self.unanswered as f64);
            said.push(message!("machines.yugabyte.unanswered", n = self.unanswered, count = count));
        }
        Message::paragraph(said)
    }
}

/// The first reading keeps its place if a later one is just as bad.
fn keep<'a, T>(least: &mut Option<Left<'a, T>>, seen: Option<(f64, T)>, at: &'a str) {
    if let Some((share, measured)) = seen
        && least.as_ref().is_none_or(|least| share < least.share)
    {
        *least = Some(Left { share, measured, at });
    }
}

/// What programs on the host could still get.
fn host_memory(node: &NodeResource) -> Option<(f64, Memory)> {
    let total = node.host_memory_total_bytes.filter(|total| *total > 0.0)?;
    let bytes = node.host_memory_available_bytes?;
    Some((bytes / total, Memory { bytes, total }))
}

fn busy_cpu(node: &NodeResource) -> Option<f64> {
    Some((node.cpu_user_fraction? + node.cpu_system_fraction?).min(1.0))
}

/// `None` as well for a process without a limit: it can't run out of what it may use.
fn process_memory(node: &NodeResource) -> Option<(f64, Memory)> {
    let memory = node.process_memory.as_ref()?;
    let total = match memory.hard_limit? {
        MemoryLimit::Bytes(total) if total > 0.0 => total,
        MemoryLimit::Bytes(_) | MemoryLimit::Unlimited => return None,
    };
    let bytes = memory.tracked_bytes?;
    Some((1.0 - bytes / total, Memory { bytes, total }))
}

fn at(at: &str) -> MessageValue {
    MessageValue::Timestamp(at.into())
}

#[cfg(test)]
mod tests;
