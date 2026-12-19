//! Measured access to a relational input, shared by portable and native insights.

use super::{NodeKind, PlanKind, PlanNode, PortablePlan, RelationalInputKind};

/// Access counts normalized to the measured execution population. Kept rows
/// and complete input cardinality each require their own positive evidence.
pub struct AccessMeasurement {
    estimated: f64,
    actual: f64,
    estimated_output: Option<f64>,
    actual_output: Option<f64>,
    completed_input: bool,
}

impl AccessMeasurement {
    /// Ancestors are supplied by the admitted plan's operator index, nearest parent first.
    pub fn from_node<'a>(
        plan: &PortablePlan,
        node_ids_unique: bool,
        node: &PlanNode,
        ancestors: impl Iterator<Item = &'a PlanNode>,
    ) -> Option<Self> {
        let access = node.facts().access_rows.filter(|access| access.is_valid())?;
        let executions =
            node.act_executions.filter(|value| value.is_finite() && *value >= 1.0 && value.fract() == 0.0)?;
        // Worker totals remain useful raw evidence, but repeated parallel execution scope is not established by
        // summing worker invocation counts. Do not normalize that population as serial operator executions.
        if !matches!(node.kind, NodeKind::Scan | NodeKind::Seek) || node.facts().parallel_threads.is_some() {
            return None;
        }
        let estimated = access.estimated_per_execution? * executions;
        let actual = access.actual_total?;
        let estimated_output = (!node.facts().estimated_rows_unavailable).then_some(node.est_rows * executions);
        let actual_output = node.act_rows;
        let invalid_output = |output: Option<f64>, accessed: f64| {
            output.is_some_and(|value| !value.is_finite() || value < 0.0 || value > accessed)
        };
        if ![estimated, actual].into_iter().all(|value| value.is_finite() && value >= 0.0)
            || invalid_output(estimated_output, estimated)
            || invalid_output(actual_output, actual)
        {
            return None;
        }
        let completed_input = plan.kind == PlanKind::Actual
            && node_ids_unique
            && completed_tvp_input(node, actual, actual_output, ancestors);
        Some(Self { estimated, actual, estimated_output, actual_output, completed_input })
    }

    pub fn output(&self) -> (Option<f64>, Option<f64>) {
        (self.estimated_output, self.actual_output)
    }

    pub fn estimated_accessed(&self) -> f64 {
        self.estimated
    }

    pub fn completed_input(&self) -> bool {
        self.completed_input
    }

    pub fn output_counts(&self) -> Option<(f64, f64)> {
        self.estimated_output.zip(self.actual_output)
    }

    pub fn actual_accessed(&self) -> f64 {
        self.actual
    }

    pub fn underestimated(&self) -> bool {
        self.actual > self.estimated
            && self.actual >= super::MISESTIMATE_MIN_ROWS
            && differs_materially(self.estimated, self.actual)
    }
}
/// An observed row total can include the last representable integer 2^53.
/// Text-validated execution counters below require a unique binary64 integer.
pub fn exact_observed_rows(rows: f64) -> bool {
    rows.is_finite() && rows >= 0.0 && rows <= (1u64 << 53) as f64 && rows.fract() == 0.0
}

/// EOF proves only this native operator exhausted its stream. Input size additionally needs one complete serial
/// TVP table scan, actual before-filter counts, and an enclosing path without repetition or early-stop semantics.
fn completed_tvp_input<'a>(
    node: &PlanNode,
    accessed: f64,
    output: Option<f64>,
    ancestors: impl Iterator<Item = &'a PlanNode>,
) -> bool {
    node.facts()
        .relational_input
        .is_some_and(|input| input.qualified_kind() == RelationalInputKind::TableValuedParameter)
        && node.kind == NodeKind::Scan
        && node.index.is_none()
        && node.seek_predicate.is_none()
        && node.children.is_empty()
        && node.act_executions == Some(1.0)
        && node.facts().estimated_rows_without_goal.is_none()
        && node.facts().scan_completion.as_ref().is_some_and(|completion| completion.is_single_completed_serial_scan())
        && exact_observed_rows(accessed)
        && output.is_some_and(exact_observed_rows)
        && complete_input_path(ancestors, node)
}

fn complete_input_path<'a>(ancestors: impl Iterator<Item = &'a PlanNode>, input: &PlanNode) -> bool {
    let mut child = input.id;
    for parent in ancestors {
        if parent.facts().estimated_rows_without_goal.is_some()
            || parent.facts().parallel_operator == Some(true)
            || serial_executions(parent) != Some(1.0)
            || !consumes_complete_input(parent, child)
        {
            return false;
        }
        child = parent.id;
    }
    true
}

fn consumes_complete_input(parent: &PlanNode, child: u32) -> bool {
    match parent.kind {
        NodeKind::Sort | NodeKind::Aggregate | NodeKind::Compute => {
            matches!(parent.children.as_slice(), [input] if input.id == child)
        }
        NodeKind::Join => {
            parent.facts().hash_build_input == Some(child)
                && parent.facts().inner_join == Some(true)
                && parent.facts().parallel_operator == Some(false)
                && parent.children.len() == 2
                && parent.children.iter().any(|input| input.id == child)
                && parent.children.iter().all(|input| {
                    input.facts().parallel_operator == Some(false)
                        && input.facts().estimated_rows_without_goal.is_none()
                        && serial_executions(input) == Some(1.0)
                })
        }
        _ => false,
    }
}

const MAX_EXACT_COUNT: u64 = (1 << 53) - 1;

/// The source-issued count is exact native text. Binary64 totals are comparable only within its integer range,
/// and an embedder's contradictory worker/output facts cannot turn it into stronger serial evidence.
pub fn serial_executions(node: &PlanNode) -> Option<f64> {
    let native = node.facts().serial_execution_count.as_deref()?;
    let count = native.parse::<u64>().ok()?;
    (count > 0
        && count <= MAX_EXACT_COUNT
        && count.to_string() == native
        && node.act_executions == Some(count as f64)
        && node.facts().parallel_threads.is_none()
        && node.act_rows.is_some_and(exact_count))
    .then_some(count as f64)
}

pub fn exact_count(value: f64) -> bool {
    value.is_finite() && value >= 0.0 && value <= MAX_EXACT_COUNT as f64 && value.fract() == 0.0
}

pub fn differs_materially(left: f64, right: f64) -> bool {
    let smaller = left.min(right);
    let larger = left.max(right);
    larger > 0.0 && (smaller == 0.0 || larger / smaller >= super::MISESTIMATE_FACTOR)
}
