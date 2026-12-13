//! Word the shared native evidence; no source access, runtime substitution or harmful-reuse verdict.
use super::digits;
use culprit_model::i18n::Message;
use culprit_model::plan::facts::RelationalInputKind;
use culprit_model::{i18n::MessageValue, message};
use culprit_mssql::request_work::execution_profile::{
    CurrentExecutionProfileEvidence, ExecutionInputRows, ExecutionInputRowsUnavailable,
};

pub(super) fn mechanism_messages(evidence: &CurrentExecutionProfileEvidence) -> Vec<Message> {
    let mut lines = Vec::new();
    for node in &evidence.nodes {
        if let Some(comparison) = &node.input_rows {
            let input = node.operator.as_ref().and_then(|operator| operator.relational_input).unwrap();
            let kind = match input.qualified_kind() {
                RelationalInputKind::TableValuedParameter => "tvp",
                RelationalInputKind::LocalTableVariable => "local",
                _ => "other",
            };
            lines.push(culprit_model::message!(
                "view.execution_profile.input.kind",
                operator_id = digits(node.node_id),
                kind = MessageValue::keyword(kind)
            ));
            if let ExecutionInputRows::SerialScan { returned, estimated } = comparison {
                lines.push(culprit_model::message!(
                    "view.execution_profile.input.output",
                    operator_id = digits(node.node_id),
                    rows = digits(returned),
                    estimate = digits(estimated),
                    comparison = MessageValue::keyword(if comparison.exceeds_estimate() { "above" } else { "other" })
                ));
            }
            if let Some(output) = &node.output_so_far {
                lines.push(culprit_model::message!(
                    "view.execution_profile.input.output_so_far",
                    operator_id = digits(node.node_id),
                    rows = digits(&output.returned),
                    estimate = digits(&output.estimated)
                ));
            }
        }
        if node
            .spill_write_pages
            .maximum
            .as_deref()
            .and_then(|value| value.parse::<i64>().ok())
            .is_some_and(|value| value > 0)
        {
            lines.push(culprit_model::message!(
                "view.execution_profile.input.spill",
                operator_id = digits(node.node_id),
                threads = digits(node.spill_write_pages.interpreted),
                minimum = digits(node.spill_write_pages.minimum.clone().unwrap()),
                maximum = digits(node.spill_write_pages.maximum.clone().unwrap())
            ));
        }
    }
    lines
}
pub(super) fn has_input(evidence: &CurrentExecutionProfileEvidence) -> bool {
    evidence.nodes.iter().any(|node| node.input_rows.is_some())
}
pub(super) fn limitations(evidence: &CurrentExecutionProfileEvidence) -> Vec<Message> {
    if !has_input(evidence) {
        return vec![];
    }
    let mut lines = vec![
        message!("view.execution_profile.input.causality"),
        message!("view.execution_profile.input.comparison_missing"),
    ];
    for node in &evidence.nodes {
        if let Some(ExecutionInputRows::Unavailable { reason }) = &node.input_rows {
            let reason = match reason {
                ExecutionInputRowsUnavailable::LimitedProfiles => "limited",
                ExecutionInputRowsUnavailable::PlanTopologyUnavailable => "topology",
                ExecutionInputRowsUnavailable::ParallelOrMultipleThreads => "parallel",
                ExecutionInputRowsUnavailable::RepeatedOrUnknownScans => "repeated",
                ExecutionInputRowsUnavailable::NativeTicksUnavailable => "ticks",
                ExecutionInputRowsUnavailable::OutputCountsUnavailable => "other",
            };
            lines.push(message!(
                "view.execution_profile.input.denominator",
                operator_id = MessageValue::Digits(node.node_id.to_string()),
                reason = MessageValue::keyword(reason)
            ));
        }
    }
    lines
}
