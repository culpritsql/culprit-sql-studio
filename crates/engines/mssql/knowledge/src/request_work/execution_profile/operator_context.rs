//! Point-only association of native operator work and its checked task's independent final-endpoint wait.
//! A task can serve several operators; no endpoint state identifies an exclusive active RelOp or data skew.
use super::input_rows::nonnegative;
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionTaskWaitKind {
    BufferRead,
    NativeLock,
    ExchangeSynchronization,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum ParallelOperatorContextGap {
    ParticipantChanged,
    ProfilesUnavailable,
    LimitedProfiles,
    LimitedTasks,
    PlanUnavailable,
    SerialOrUnknownTopology,
    InsufficientCheckedTasks,
    UnverifiedTask,
    UnsupportedWait,
    NoObservedPhysicalReads,
    UnknownWorkCounters,
    MultipleProfiledOperators,
    BlockingOwnerIdentityUnavailable,
    ExchangeCauseUnavailable,
    PresentationLimited,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParallelOperatorObservation {
    pub node_id: u32,
    pub thread_id: u32,
    pub kind: ExecutionTaskWaitKind,
    pub native_wait: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_ms: Option<Counter>,
    pub task_observed_at: String,
    pub profile_observed_from: String,
    pub profile_observed_until: String,
    /// Count of observed nodes using this task, not an inventory of the entire execution.
    pub profiled_nodes_for_task: u32,
    /// Distinct checked task associations observed for this node, never live DOP or all threads.
    pub checked_tasks_at_node: u32,
    pub operator: MssqlExecutionOperator,
    #[serde(deserialize_with = "Option::deserialize")]
    pub physical_reads: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rows_read: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rows_returned: Option<Counter>,
}
impl ParallelOperatorObservation {
    /// This is a difference between native counters at one operator, never a workload selectivity/health verdict.
    pub fn read_more_than_returned(&self) -> bool {
        self.rows_read.zip(self.rows_returned).is_some_and(|(read, returned)| read > returned)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ParallelOperatorContext {
    pub examined_profile_rows: u32,
    pub observations: Vec<ParallelOperatorObservation>,
    pub gaps: Vec<ParallelOperatorContextGap>,
}
impl ParallelOperatorContext {
    pub fn from_point<Focus: ExecutionFocus>(point: &MssqlCurrentExecutionProfilePoint<Focus>) -> Result<Self> {
        if !point.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let mut result = Self { examined_profile_rows: 0, observations: vec![], gaps: vec![] };
        if point.binding != FocusedRequestBinding::Matched || point.membership != FocusedRequestMembership::Observed {
            result.add_gap(ParallelOperatorContextGap::ParticipantChanged);
            return Ok(result);
        }
        let MssqlExecutionProfiles::Observed { observed_from, observed_until, rows, limited, operators } =
            &point.profiles
        else {
            result.add_gap(ParallelOperatorContextGap::ProfilesUnavailable);
            return Ok(result);
        };
        result.examined_profile_rows = rows.len() as u32;
        if *limited {
            result.add_gap(ParallelOperatorContextGap::LimitedProfiles);
            return Ok(result);
        }
        let Some((before, after)) = point.workers_before.as_ref().zip(point.workers_after.as_ref()) else {
            result.add_gap(ParallelOperatorContextGap::UnverifiedTask);
            return Ok(result);
        };
        if before.limited || after.limited {
            result.add_gap(ParallelOperatorContextGap::LimitedTasks);
            return Ok(result);
        }
        if matches!(operators, MssqlExecutionOperators::Unavailable { .. }) {
            result.add_gap(ParallelOperatorContextGap::PlanUnavailable);
            return Ok(result);
        }
        let profile = ProfileContext::new(point, rows, operators, after, observed_from, observed_until);
        for row in rows {
            result.observe(row, &profile);
        }
        Ok(result)
    }
    fn observe(&mut self, row: &MssqlOperatorThreadProfile, profile: &ProfileContext<'_>) {
        let (operators, after, from, until) = (profile.operators, profile.after, profile.from, profile.until);
        let Some(operator) =
            operators.node(row.node_id).filter(|operator| operator.native_operator == row.physical_operator)
        else {
            self.add_gap(ParallelOperatorContextGap::PlanUnavailable);
            return;
        };
        if operator.parallel == Some(false) {
            return;
        }
        if operator.parallel.is_none() {
            self.add_gap(ParallelOperatorContextGap::SerialOrUnknownTopology);
            return;
        }
        let checked_tasks = profile.checked_tasks_at_node(row.node_id);
        if checked_tasks < 2 {
            self.add_gap(ParallelOperatorContextGap::InsufficientCheckedTasks);
            return;
        }
        let task = row.task_address.as_deref().and_then(|address| profile.checked_tasks.get(address).copied());
        let Some(task) = task else {
            self.add_gap(ParallelOperatorContextGap::UnverifiedTask);
            return;
        };
        let Some(wait) = task.wait.as_ref() else {
            return;
        };
        let Some(kind) = wait_kind(&wait.native_type) else {
            self.add_gap(ParallelOperatorContextGap::UnsupportedWait);
            return;
        };
        if kind == ExecutionTaskWaitKind::ExchangeSynchronization {
            self.add_gap(ParallelOperatorContextGap::ExchangeCauseUnavailable);
            return;
        }
        let physical_reads = row.counters.physical_reads.as_deref().and_then(nonnegative);
        if kind == ExecutionTaskWaitKind::BufferRead && !physical_reads.is_some_and(|reads| reads.get() > 0) {
            self.add_gap(if physical_reads.is_none() {
                ParallelOperatorContextGap::UnknownWorkCounters
            } else {
                ParallelOperatorContextGap::NoObservedPhysicalReads
            });
            return;
        }
        if kind == ExecutionTaskWaitKind::NativeLock {
            self.add_gap(ParallelOperatorContextGap::BlockingOwnerIdentityUnavailable);
        }
        let node_count =
            row.task_address.as_deref().and_then(|address| profile.task_node_counts.get(address)).copied().unwrap_or(0);
        if node_count > 1 {
            self.add_gap(ParallelOperatorContextGap::MultipleProfiledOperators);
        }
        if self.observations.len() == MAX_PRESENTED_EXECUTION_NODES {
            self.add_gap(ParallelOperatorContextGap::PresentationLimited);
            return;
        }
        self.observations.push(ParallelOperatorObservation {
            node_id: row.node_id,
            thread_id: row.thread_id,
            kind,
            native_wait: wait.native_type.clone(),
            wait_ms: wait.elapsed_ms,
            task_observed_at: after.observed_at.clone(),
            profile_observed_from: from.into(),
            profile_observed_until: until.into(),
            profiled_nodes_for_task: node_count,
            checked_tasks_at_node: checked_tasks,
            operator: operator.clone(),
            physical_reads,
            rows_read: row.counters.rows_read.as_deref().and_then(nonnegative),
            rows_returned: row.counters.rows_returned.as_deref().and_then(nonnegative),
        });
    }
    fn add_gap(&mut self, gap: ParallelOperatorContextGap) {
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }
}
struct ProfileContext<'a> {
    operators: &'a MssqlExecutionOperators,
    after: &'a MssqlSelectedWorkerPoint,
    from: &'a str,
    until: &'a str,
    checked_tasks: BTreeMap<&'a str, &'a MssqlWorkerTask>,
    node_task_counts: BTreeMap<u32, u32>,
    task_node_counts: BTreeMap<&'a str, u32>,
}
impl<'a> ProfileContext<'a> {
    fn new<Focus: ExecutionFocus>(
        point: &'a MssqlCurrentExecutionProfilePoint<Focus>,
        rows: &'a [MssqlOperatorThreadProfile],
        operators: &'a MssqlExecutionOperators,
        after: &'a MssqlSelectedWorkerPoint,
        from: &'a str,
        until: &'a str,
    ) -> Self {
        let mut checked_tasks = BTreeMap::new();
        let mut task_nodes = BTreeMap::<&str, BTreeSet<u32>>::new();
        let mut node_tasks = BTreeMap::<u32, BTreeSet<&str>>::new();
        for row in rows {
            let Some(address) = row.task_address.as_deref() else { continue };
            task_nodes.entry(address).or_default().insert(row.node_id);
            let task = point
                .workers_before
                .as_ref()
                .and_then(|before| before.same_assigned_task(after, point.focus.actor(), address));
            if let Some(task) = task {
                checked_tasks.insert(address, task);
                node_tasks.entry(row.node_id).or_default().insert(address);
            }
        }
        Self {
            operators,
            after,
            from,
            until,
            checked_tasks,
            node_task_counts: node_tasks.into_iter().map(|(id, tasks)| (id, tasks.len() as u32)).collect(),
            task_node_counts: task_nodes.into_iter().map(|(address, nodes)| (address, nodes.len() as u32)).collect(),
        }
    }
    fn checked_tasks_at_node(&self, node_id: u32) -> u32 {
        self.node_task_counts.get(&node_id).copied().unwrap_or(0)
    }
}

fn wait_kind(native: &str) -> Option<ExecutionTaskWaitKind> {
    if MssqlParallelExchangeWait::from_native(native).is_some() {
        return Some(ExecutionTaskWaitKind::ExchangeSynchronization);
    }
    match native {
        // Shared-mode PAGEIOLATCH is a buffer read from disk; other latch modes retain their own meaning.
        "PAGEIOLATCH_SH" => Some(ExecutionTaskWaitKind::BufferRead),
        "LCK_M_S" | "LCK_M_U" | "LCK_M_X" | "LCK_M_IS" | "LCK_M_IX" | "LCK_M_SIX" | "LCK_M_SCH_S" | "LCK_M_SCH_M"
        | "LCK_M_RS_S" | "LCK_M_RS_U" => Some(ExecutionTaskWaitKind::NativeLock),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_endpoint_waits_preserve_only_qualified_read_lock_and_exchange_roles() {
        assert_eq!(wait_kind("PAGEIOLATCH_SH"), Some(ExecutionTaskWaitKind::BufferRead));
        assert_eq!(wait_kind("LCK_M_S"), Some(ExecutionTaskWaitKind::NativeLock));
        assert_eq!(wait_kind("CXCONSUMER"), Some(ExecutionTaskWaitKind::ExchangeSynchronization));
        for unknown in ["PAGEIOLATCH_EX", "PAGEIOLATCH_NL", "PAGELATCH_SH", "LCK_M_future", ""] {
            assert_eq!(wait_kind(unknown), None);
        }
    }

    const AT: &str = "2020-01-01T12:00:00Z";

    /// A scan that reads from disk in every one of these threads, each with its own checked task.
    fn scan_with(threads: u32) -> ParallelOperatorContext {
        use crate::{plan_cache::reads, test_support::workers::native_point};
        let unread = DefinitionPayload::Unavailable { reason: culprit_model::plan::PayloadUnavailable::NotCollected };
        let operator = "Clustered Index Scan";
        let operators = MssqlExecutionOperators::Observed {
            context: Box::new(reads::cached_statements::context(&reads::grants::fixture::row()).unwrap()),
            plan_sha256: digest(b"plan"),
            nodes: vec![MssqlExecutionOperator {
                node_id: 3,
                parent_node_id: None,
                kind: NodeKind::Scan,
                parallel: Some(true),
                inner_join: None,
                hash_build_input: None,
                relational_input: None,
                native_operator: operator.into(),
                object: None,
                index: None,
                predicate: unread.clone(),
                seek_predicate: unread,
            }],
        };
        let reading = |thread: u32| {
            let mut task = native_point().tasks.remove(0);
            task.address = format!("A{thread:015}");
            task.wait = Some(MssqlWorkerWait {
                task_address: task.address.clone(),
                session_id: task.session_id,
                execution_context_id: task.execution_context_id,
                native_type: "PAGEIOLATCH_SH".into(),
                elapsed_ms: Some(Counter::new(4)),
                request_id: task.request_id,
                scheduler_id: task.scheduler_id,
                parent_node_id: task.parent_node_id,
                request: task.request.clone(),
                blocking_task_address: None,
                blocking_session_id: None,
                blocking_execution_context_id: None,
            });
            task
        };
        let after = MssqlSelectedWorkerPoint {
            observed_at: AT.into(),
            tasks: (1..=threads).map(reading).collect(),
            limited: false,
        };
        let tasks = || after.tasks.iter().map(|task| task.address.as_str());
        let profile = ProfileContext {
            operators: &operators,
            after: &after,
            from: AT,
            until: AT,
            checked_tasks: tasks().zip(&after.tasks).collect(),
            node_task_counts: BTreeMap::from([(3, threads)]),
            task_node_counts: tasks().map(|address| (address, 1)).collect(),
        };
        let mut shown = ParallelOperatorContext { examined_profile_rows: threads, observations: vec![], gaps: vec![] };
        for (thread_id, address) in (1..).zip(tasks()) {
            let row = serde_json::json!({
                "node_id": 3, "thread_id": thread_id, "task_address": address, "physical_operator": operator,
                "counters": {
                    "rows_returned": null, "rows_read": null, "estimated_rows": null, "elapsed_ms": null, "cpu_ms": null,
                    "logical_reads": null, "physical_reads": "8", "read_ahead_reads": null, "spill_write_pages": null,
                    "end_of_scans": null, "scans": null, "rebinds": null, "rewinds": null
                },
                "open_ticks": null, "close_ticks": null, "database_id": null, "object_id": null, "index_id": null
            });
            shown.observe(&serde_json::from_value(row).unwrap(), &profile);
        }
        shown
    }

    #[test]
    fn one_checked_task_is_not_shown_as_parallel_work() {
        let one = scan_with(1);
        assert!(one.observations.is_empty());
        assert_eq!(one.gaps, [ParallelOperatorContextGap::InsufficientCheckedTasks]);
        let two = scan_with(2);
        assert_eq!(two.observations.iter().map(|shown| shown.checked_tasks_at_node).collect::<Vec<_>>(), [2, 2]);
        assert!(two.gaps.is_empty());
    }

    #[test]
    fn a_plan_with_more_threads_than_can_be_shown_says_that_some_are_left_out() {
        let limit = MAX_PRESENTED_EXECUTION_NODES as u32;
        assert!(scan_with(limit).gaps.is_empty());
        let more = scan_with(limit + 1);
        assert_eq!(more.observations.len(), MAX_PRESENTED_EXECUTION_NODES);
        assert_eq!(more.gaps, [ParallelOperatorContextGap::PresentationLimited]);
    }
}
