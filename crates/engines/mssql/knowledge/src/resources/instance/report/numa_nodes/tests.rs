//! CPU and memory nodes are two populations: each says how much of itself was read.
use super::*;
use crate::{resources::numa_nodes::tests::sample, test_support::cpu_pools::context};
use culprit_model::{ErrorCode, native_counters::MeasurementValue};

struct Nodes {
    rows: Vec<(&'static str, NativeCounterSet)>,
    cpu: StateSourceCoverage,
    memory: StateSourceCoverage,
    total: u32,
    complete: bool,
}

/// One CPU node and one memory node, both read completely.
fn nodes() -> Nodes {
    let one = |kind: MssqlNumaNodeKind| StateSourceCoverage::collected(kind.source().into(), 1);
    Nodes {
        rows: MssqlNumaNodeKind::ALL.into_iter().map(|kind| (kind.source(), sample(kind))).collect(),
        cpu: one(MssqlNumaNodeKind::Cpu),
        memory: one(MssqlNumaNodeKind::Memory),
        total: 2,
        complete: true,
    }
}

impl Nodes {
    fn explain(&self) -> Result<InstanceResourceReport> {
        let rows = self.rows.iter().map(|(source, sample)| (*source, sample)).collect::<Vec<_>>();
        let coverages = [self.cpu.clone(), self.memory.clone()];
        explain_populations(context(), &coverages, &rows, self.total, self.complete)
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }
}

#[test]
fn a_complete_read_shows_both_kinds_of_nodes() {
    let report = nodes().explain().unwrap();
    assert_eq!(report.source_state, SourceState::Collected);
    let nodes = report.numa_nodes.unwrap();
    assert_eq!(nodes.populations.iter().map(|kind| kind.entries.len()).collect::<Vec<_>>(), [1, 1]);
    assert!(nodes.populations.iter().all(|kind| !kind.entries_limited && kind.source_state == SourceState::Collected));
}

/// A node under load, with what `urgency` compares.
fn loaded(kind: MssqlNumaNodeKind, id: u32, counts: &[(&str, u64)]) -> NativeCounterSet {
    let mut node = sample(kind);
    node.identity.id = id.to_string();
    for (name, count) in counts {
        let counter = node.counters.iter_mut().find(|counter| counter.key == *name).unwrap();
        counter.value = MeasurementValue::count(*count);
    }
    node
}

/// A text shows the first three nodes, and a large server has more.
#[test]
fn the_nodes_under_the_most_load_come_first_and_a_node_without_a_goal_comes_last() {
    let (cpu, memory) = (MssqlNumaNodeKind::Cpu, MssqlNumaNodeKind::Memory);
    let processors = [(0, 2), (1, 9), (2, 0), (3, 9)];
    let busy = processors
        .map(|(id, tasks)| loaded(cpu, id, &[("avg_load_balance", tasks), ("active_worker_count", u64::from(id))]));
    // The last one serves administrators only, and has no goal.
    let used = [(0, 500, 1_000), (1, 900, 1_000), (2, 600, 400), (64, 5_000, 0)];
    let full = used.map(|(id, pages, goal)| loaded(memory, id, &[("pages_kb", pages), ("target_kb", goal)]));
    let read = nodes().with(|nodes| {
        nodes.rows = busy.into_iter().map(|node| (cpu.source(), node)).collect();
        nodes.rows.extend(full.into_iter().map(|node| (memory.source(), node)));
        (nodes.cpu.records, nodes.memory.records, nodes.total) = (4, 4, 8);
    });
    let report = read.explain().unwrap().numa_nodes.unwrap();
    let order = report.populations.iter().map(|kind| kind.entries.iter().map(|node| node.node_id.as_str()).collect());
    assert_eq!(order.collect::<Vec<Vec<_>>>(), [["3", "1", "0", "2"], ["2", "1", "0", "64"]]);
}

#[test]
fn rows_that_do_not_add_up_are_refused() {
    let cpu = MssqlNumaNodeKind::Cpu;
    type Change = fn(&mut Nodes);
    let refused: [(&str, Change); 7] = [
        ("more rows than were read", |nodes| nodes.total = 1),
        ("a complete read that lost a row", |nodes| nodes.total = 3),
        ("a complete kind that lost a row", |nodes| nodes.cpu.records = 2),
        ("more rows of a kind than were read", |nodes| {
            nodes.cpu.records = 0;
            nodes.complete = false;
        }),
        ("rows of a kind that could not be read", |nodes| nodes.cpu.state = SourceState::Unavailable),
        ("rows of another source", |nodes| {
            nodes.rows.push(("another-source", sample(MssqlNumaNodeKind::Cpu)));
            nodes.total = 3;
        }),
        ("one node twice", |nodes| {
            nodes.rows.push((MssqlNumaNodeKind::Cpu.source(), sample(MssqlNumaNodeKind::Cpu)));
            nodes.cpu.records = 2;
            nodes.total = 3;
        }),
    ];
    for (case, change) in refused {
        assert!(nodes().with(change).explain().is_err(), "{case}");
    }
    let swapped = nodes().with(|nodes| nodes.rows[1] = (MssqlNumaNodeKind::Memory.source(), sample(cpu)));
    assert!(swapped.explain().is_err(), "a CPU node in the memory nodes");
}

#[test]
fn a_read_that_stopped_early_is_partial_even_without_a_missing_row() {
    let stopped = nodes().with(|nodes| nodes.complete = false).explain().unwrap();
    assert_eq!(stopped.source_state, SourceState::Partial);
    let unread = |nodes: &mut Nodes| {
        nodes.rows.clear();
        nodes.cpu =
            StateSourceCoverage::unavailable(MssqlNumaNodeKind::Cpu.source().into(), ErrorCode::PermissionDenied, None);
        nodes.memory = StateSourceCoverage::unavailable(
            MssqlNumaNodeKind::Memory.source().into(),
            ErrorCode::PermissionDenied,
            None,
        );
        nodes.total = 0;
    };
    assert_eq!(nodes().with(unread).explain().unwrap().source_state, SourceState::Unavailable);
    let half = nodes().with(|nodes| {
        nodes.rows.truncate(1);
        nodes.memory = StateSourceCoverage::unavailable(
            MssqlNumaNodeKind::Memory.source().into(),
            ErrorCode::PermissionDenied,
            None,
        );
        nodes.total = 1;
    });
    assert_eq!(half.explain().unwrap().source_state, SourceState::Partial);
}

#[test]
fn unavailable_original_never_acquires_clock_population_or_aggregate_memory_proof() {
    let report = unavailable(&culprit_model::message!("view.numa_nodes.invalid"));
    let nodes = report.numa_nodes.unwrap();
    assert!(nodes.context.is_none() && nodes.populations.is_empty());
    assert!(!nodes.read_complete);
    assert!(report.groups.is_empty() && report.observed_at.is_none() && report.native_populations_complete.is_none());
    assert_eq!(report.source_state, SourceState::Unavailable);
}
