//! The rows that a step read against the rows that were expected, and what a difference between them says.

use super::*;
use culprit_model::native_counters::{MAX_UNROUNDED_COUNT, is_unrounded_count};
use culprit_model::plan::MISESTIMATE_MIN_ROWS;
use culprit_model::plan_facts::RelationalInputKind;
use culprit_model::{i18n::Message, message};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessDifference {
    Volume,
    Selectivity,
    Both,
    Undetermined,
}

/// Access counts normalized to the measured execution population. Kept rows
/// and complete input cardinality each require their own positive evidence.
pub(super) struct AccessMeasurement {
    estimated: f64,
    actual: f64,
    estimated_output: Option<f64>,
    actual_output: Option<f64>,
    completed_input: bool,
}

impl AccessMeasurement {
    pub(super) fn from_node(cx: &Cx<'_>, node: &PlanNode) -> Option<Self> {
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
        let estimated_output = node.stated_rows().map(|rows| rows * executions);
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
        let completed_input = cx.plan.kind == PlanKind::Actual
            && cx.node_ids_unique
            && completed_tvp_input(node, actual, actual_output, cx.ancestors(node));
        Some(Self { estimated, actual, estimated_output, actual_output, completed_input })
    }

    pub(super) fn estimated_accessed(&self) -> f64 {
        self.estimated
    }

    pub(super) fn completed_input(&self) -> bool {
        self.completed_input
    }

    pub(super) fn output_counts(&self) -> Option<(f64, f64)> {
        self.estimated_output.zip(self.actual_output)
    }

    pub(super) fn actual_accessed(&self) -> f64 {
        self.actual
    }

    pub(super) fn underestimated(&self) -> bool {
        self.actual > self.estimated
            && self.actual >= MISESTIMATE_MIN_ROWS
            && differs_materially(self.estimated, self.actual)
    }

    fn difference(&self) -> Option<AccessDifference> {
        let (expected, output) = self.output_counts()?;
        let volume = differs_materially(self.estimated, self.actual);
        let selectivity = self.estimated > 0.0
            && self.actual > 0.0
            && differs_materially(expected / self.estimated, output / self.actual);
        Some(match (volume, selectivity) {
            (true, false) => AccessDifference::Volume,
            (false, true) => AccessDifference::Selectivity,
            (true, true) => AccessDifference::Both,
            (false, false) => AccessDifference::Undetermined,
        })
    }

    pub(super) fn detail(&self) -> Message {
        let (estimated, actual) = (format::plan_rows(self.estimated), format::plan_rows(self.actual));
        let counts = if self.completed_input {
            message!("insight.relational_input.completed_input_counts", estimated = estimated, actual = actual)
        } else {
            message!("insight.relational_input.access_counts", estimated = estimated, actual = actual)
        };
        let distinction = match self.difference() {
            Some(AccessDifference::Volume) if self.completed_input => {
                message!("insight.relational_input.completed_input_volume")
            }
            Some(AccessDifference::Undetermined) if self.completed_input => {
                message!("insight.relational_input.completed_input_undetermined")
            }
            Some(AccessDifference::Volume) => message!("insight.relational_input.access_volume"),
            Some(AccessDifference::Selectivity) => message!("insight.relational_input.selectivity"),
            Some(AccessDifference::Both) => message!("insight.relational_input.access_and_selectivity"),
            Some(AccessDifference::Undetermined) => message!("insight.relational_input.access_undetermined"),
            None => self.unavailable_output_detail(),
        };
        Message::paragraph(vec![counts, distinction])
    }

    pub(super) fn investigation(&self) -> Message {
        match self.difference() {
            Some(AccessDifference::Volume) if self.completed_input => {
                message!("insight.relational_input.investigate_completed_input")
            }
            Some(AccessDifference::Volume) => message!("insight.relational_input.investigate_volume"),
            Some(AccessDifference::Selectivity) => message!("insight.relational_input.investigate_selectivity"),
            Some(AccessDifference::Both | AccessDifference::Undetermined) | None => {
                message!("insight.relational_input.investigate_both")
            }
        }
    }

    pub(super) fn output_detail(&self) -> Option<Message> {
        let (estimated, actual) = self.output_counts()?;
        Some(message!(
            "insight.relational_input_access.output_counts",
            estimated = format::plan_rows(estimated),
            actual = format::plan_rows(actual)
        ))
    }

    pub(super) fn root_output_detail(&self, cx: &Cx<'_>, node: &PlanNode) -> Option<Message> {
        (self.completed_input && cx.plan.root.id != node.id)
            .then_some(cx.plan.root.act_rows)
            .flatten()
            .filter(|value| exact_observed_rows(*value))
            .map(|rows| message!("insight.relational_input.root_output", actual = format::plan_rows(rows)))
    }

    fn unavailable_output_detail(&self) -> Message {
        match (self.estimated_output, self.actual_output) {
            (Some(estimated), None) => message!(
                "insight.relational_input_access.actual_output_unavailable",
                estimated = format::plan_rows(estimated)
            ),
            (None, Some(actual)) => message!(
                "insight.relational_input_access.estimated_output_unavailable",
                actual = format::plan_rows(actual)
            ),
            _ => message!("insight.relational_input_access.output_unavailable"),
        }
    }
}

/// An observed row total can include the last representable integer 2^53.
/// Text-validated execution counters below require a unique binary64 integer.
fn exact_observed_rows(rows: f64) -> bool {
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

/// The source-issued count is exact native text. Binary64 totals are comparable only within its integer range,
/// and an embedder's contradictory worker/output facts cannot turn it into stronger serial evidence.
pub(super) fn serial_executions(node: &PlanNode) -> Option<f64> {
    let native = node.facts().serial_execution_count.as_deref()?;
    let count = native.parse::<u64>().ok()?;
    (count > 0
        && count <= MAX_UNROUNDED_COUNT
        && count.to_string() == native
        && node.act_executions == Some(count as f64)
        && node.facts().parallel_threads.is_none()
        && node.act_rows.is_some_and(is_unrounded_count))
    .then_some(count as f64)
}

pub(super) fn differs_materially(left: f64, right: f64) -> bool {
    let smaller = left.min(right);
    let larger = left.max(right);
    larger > 0.0 && (smaller == 0.0 || larger / smaller >= MISESTIMATE_FACTOR)
}

#[cfg(test)]
mod tests;
