//! Current request fields and lightweight operator profiling from SQL Server.
#[cfg(feature = "plan-codecs")]
pub mod reads;
use crate::row::{NativeRow, optional_nonnegative_number};
use culprit_model::{
    Result,
    actual::{NodeProgress, NodeState},
    plan::{PlanWire, PortablePlan},
};
use culprit_mssql_portable::plan::MssqlPlanFacts;

#[derive(Default)]
pub struct MssqlProgress {
    pub session: String,
    pub taken_at: String,
    pub running: Option<bool>,
    pub state: Option<String>,
    pub wait: Option<String>,
    pub wait_ms: Option<f64>,
    pub elapsed_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    pub page_server_reads: Option<String>,
    pub statement: Option<String>,
    pub plan: Option<PlanWire<MssqlPlanFacts>>,
    pub nodes: Vec<NodeProgress>,
    pub command_completion: Option<CommandCompletion>,
    pub note: Option<culprit_model::i18n::ReportText>,
}

impl MssqlProgress {
    pub fn unobserved(session: &str, taken_at: String) -> Self {
        Self { session: session.into(), taken_at, ..Default::default() }
    }

    pub fn into_query_progress<Plan, Work>(
        self,
        bind_plan: impl FnOnce(PlanWire<MssqlPlanFacts>) -> Result<Plan>,
    ) -> Result<
        culprit_protocol::query_progress::QueryProgress<
            Plan,
            Work,
            culprit_mssql_portable::reports::page_reads::PageServerReadExplanation,
        >,
    > {
        let mut progress =
            culprit_protocol::query_progress::QueryProgress::unobserved(&self.session, crate::ID, self.taken_at);
        progress.running = self.running;
        progress.state = self.state;
        progress.wait = self.wait;
        progress.wait_ms = self.wait_ms;
        progress.elapsed_ms = self.elapsed_ms;
        progress.cpu_ms = self.cpu_ms;
        progress.logical_reads = self.logical_reads;
        progress.page_server_reads = self.page_server_reads;
        progress.statement = self.statement;
        progress.plan = self.plan.map(bind_plan).transpose()?;
        progress.nodes = self.nodes;
        progress.note = self.note;
        progress.estimate = self.command_completion.map(CommandCompletion::estimate);
        Ok(progress)
    }
}

pub struct CommandCompletion {
    pub fraction: f64,
    pub command: String,
}

impl CommandCompletion {
    pub fn from_row(row: &NativeRow) -> Option<Self> {
        let percent =
            row.f64("percent_complete").filter(|value| value.is_finite() && *value > 0.0 && *value <= 100.0)?;
        Some(Self { fraction: percent / 100.0, command: row.string("command").trim().into() })
    }

    pub fn estimate(self) -> culprit_protocol::query_progress::StatementEstimate {
        culprit_protocol::query_progress::StatementEstimate::Command {
            fraction: self.fraction,
            basis: Self::basis(&self.command),
        }
    }

    pub fn basis(command: &str) -> String {
        culprit_model::t!("provider.mssql.progress.own_estimate", command = command)
    }
}

struct Counters {
    rows: Option<f64>,
    est: Option<f64>,
    elapsed: Option<f64>,
    cpu: Option<f64>,
    reads: Option<f64>,
    end_of_scans: Option<f64>,
    replays: Option<f64>,
    closed: bool,
}

fn counters(r: &NativeRow) -> Result<Counters> {
    Ok(Counters {
        rows: optional_nonnegative_number(r, "row_count")?,
        est: optional_nonnegative_number(r, "estimate_row_count")?,
        elapsed: r.f64("elapsed_ms"),
        cpu: r.f64("cpu_ms"),
        reads: r.f64("logical_reads"),
        end_of_scans: optional_nonnegative_number(r, "end_of_scans")?,
        replays: optional_nonnegative_number(r, "replays")?,
        closed: r.f64("closed") == Some(1.0),
    })
}

fn producing(c: &Counters) -> bool {
    c.rows.is_some_and(|rows| rows > 0.0) || c.elapsed.is_some_and(|t| t > 0.0) || c.cpu.is_some_and(|t| t > 0.0)
}

/// An operator ran to completion when every thread closed it, or it finished its scan without being re-executed, or
/// its inputs are done and it produced (about) what was estimated.
fn finished(c: &Counters, est: Option<f64>, inputs_done: bool) -> bool {
    // A re-executed operator (the inner side of a loop) is only done when its driver is; its counters can't say.
    c.closed
        || (c.replays.is_some_and(|replays| replays <= 1.0)
            && c.rows.zip(est).is_some_and(|(rows, estimate)| {
                (c.end_of_scans.is_some_and(|scans| scans >= 1.0) && rows >= estimate * 0.99)
                    || (inputs_done && estimate >= 1.0 && rows >= estimate * 0.9)
            }))
}

pub fn node_progress<'a>(
    profiles: impl IntoIterator<Item = &'a NativeRow>,
    plan: Option<&PortablePlan>,
) -> Result<Vec<NodeProgress>> {
    let mut raw = std::collections::HashMap::new();
    for r in profiles {
        if let Some(id) = r.f64("node_id") {
            raw.insert(id as u32, counters(r)?);
        }
    }
    let progress = |id: u32, c: &Counters, est: Option<f64>, state: NodeState| NodeProgress {
        node_id: id,
        state,
        rows: c.rows,
        est_rows: est,
        elapsed_ms: c.elapsed,
        cpu_ms: c.cpu,
        logical_reads: c.reads,
        fraction: None,
        over_estimate: None,
    };
    let Some(plan) = plan else {
        // No plan to place operators in: judge each on its own counters.
        return Ok(raw
            .iter()
            .map(|(id, c)| {
                let state = if finished(c, c.est, true) {
                    NodeState::Done
                } else if producing(c) {
                    NodeState::Running
                } else {
                    NodeState::Pending
                };
                progress(*id, c, c.est, state)
            })
            .collect());
    };
    fn visit(
        node: &culprit_model::plan::PlanNode,
        raw: &std::collections::HashMap<u32, Counters>,
        out: &mut Vec<(u32, NodeState, Option<f64>)>,
    ) -> NodeState {
        let inputs: Vec<NodeState> = node.children.iter().map(|c| visit(c, raw, out)).collect();
        let Some(c) = raw.get(&node.id) else {
            // Operators lightweight profiling doesn't track (Compute Scalar) follow their inputs.
            let state = if inputs.iter().all(|s| *s == NodeState::Done) && !inputs.is_empty() {
                NodeState::Done
            } else if inputs.iter().any(|s| *s != NodeState::Pending) {
                NodeState::Running
            } else {
                NodeState::Pending
            };
            return state;
        };
        // The plan uses zero when it has no estimate. It can supply a positive estimate, while a
        // measured zero from the profile remains distinguishable from a missing profile value.
        let plan_estimate = node.est_rows_total();
        let est = if plan_estimate.is_finite() && plan_estimate > 0.0 {
            Some(c.est.map_or(plan_estimate, |estimate| estimate.max(plan_estimate)))
        } else {
            c.est
        };
        let inputs_done = inputs.iter().all(|s| *s == NodeState::Done);
        let state = if finished(c, est, inputs_done) {
            NodeState::Done
        } else if producing(c) || inputs.iter().any(|s| *s != NodeState::Pending) {
            NodeState::Running
        } else {
            NodeState::Pending
        };
        out.push((node.id, state, est));
        state
    }
    let mut states = Vec::new();
    visit(&plan.root, &raw, &mut states);
    Ok(states.into_iter().filter_map(|(id, state, est)| raw.get(&id).map(|c| progress(id, c, est, state))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn counters(rows: f64, est: f64, end_of_scans: f64, replays: f64, elapsed: f64) -> Counters {
        Counters {
            rows: Some(rows),
            est: Some(est),
            elapsed: Some(elapsed),
            cpu: None,
            reads: None,
            end_of_scans: Some(end_of_scans),
            replays: Some(replays),
            closed: false,
        }
    }

    #[test]
    fn missing_profile_replay_count_cannot_prove_an_operator_finished() {
        use crate::row::Val;
        for (replays, closed, expected) in
            [(Val::Null, 0, NodeState::Running), (Val::Int(0), 0, NodeState::Done), (Val::Null, 1, NodeState::Done)]
        {
            let row = NativeRow::of(&[
                ("node_id", Val::Int(1)),
                ("row_count", Val::Int(10)),
                ("estimate_row_count", Val::Int(10)),
                ("end_of_scans", Val::Null),
                ("replays", replays),
                ("closed", Val::Int(closed)),
            ]);
            assert_eq!(node_progress([&row], None).unwrap()[0].state, expected);
        }
    }

    #[test]
    fn null_row_count_cannot_complete_a_profile_with_a_known_estimate() {
        use crate::row::Val;
        let progress = |row_count| {
            let row = NativeRow::of(&[
                ("node_id", Val::Int(1)),
                ("row_count", row_count),
                ("estimate_row_count", Val::Int(0)),
                ("end_of_scans", Val::Int(1)),
                ("replays", Val::Int(0)),
            ]);
            node_progress([&row], None).unwrap().remove(0)
        };
        let mut absent = progress(Val::Null);
        absent.assess();
        assert_eq!((absent.rows, absent.est_rows), (None, Some(0.0)));
        assert_eq!(absent.fraction, None);
        let zero = progress(Val::Int(0));
        assert_eq!(zero.rows, Some(0.0));
        assert_eq!(zero.state, NodeState::Done);
    }

    #[test]
    fn scan_end_inference_requires_an_observed_positive_count() {
        use crate::row::Val;
        for (sample, expected, done) in
            [(Val::Null, None, false), (Val::Int(0), Some(0.0), false), (Val::Int(1), Some(1.0), true)]
        {
            let row = NativeRow::of(&[
                ("row_count", Val::Int(10)),
                ("estimate_row_count", Val::Null),
                ("end_of_scans", sample),
                ("replays", Val::Int(0)),
            ]);
            let counters = super::counters(&row).unwrap();
            assert_eq!(counters.end_of_scans, expected);
            assert_eq!(finished(&counters, Some(10.0), false), done);
        }
    }

    #[test]
    fn state_comes_from_counters_when_timestamps_are_zero() {
        // A finished scan, a spool replayed for every outer row, a loop still going.
        assert!(finished(&counters(1_500_000.0, 1_500_000.0, 0.0, 0.0, 69.0), Some(1_500_000.0), true));
        assert!(!finished(&counters(95_000_000.0, 104_000_000.0, 478.0, 478.0, 0.0), Some(104_000_000.0), true));
        assert!(!finished(&counters(9_000.0, 200_000.0, 0.0, 1.0, 22_000.0), Some(200_000.0), false));
        assert!(producing(&counters(0.0, 1.0, 0.0, 0.0, 5.0)));
        assert!(!producing(&Counters { elapsed: None, ..counters(0.0, 1.0, 0.0, 0.0, 0.0) }));
    }
}
