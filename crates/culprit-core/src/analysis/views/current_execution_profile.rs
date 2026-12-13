//! One pure explanation over the authenticated current-execution point. Uneven output is descriptive.

use culprit_mssql::request_work::execution_profile::{
    CurrentExecutionProfileEvidence, ExecutionProfileAvailability, ExecutionTaskContext, MAX_PRESENTED_EXECUTION_NODES,
    MssqlExecutionOperators, MssqlExecutionProfiles, ParallelOperatorContext,
};

use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::{Result, locate_error};
use culprit_model::{i18n::ReportText, message};

pub fn explain(
    answer: &CurrentExecutionProfileAnswer,
    point: &MssqlCurrentExecutionProfilePoint,
) -> Result<CurrentExecutionProfileReport> {
    Ok(explain_recorded(answer, point)?.0)
}

/// The report, plus the paragraph whose render is `summary` joined with `mechanisms`.
pub fn explain_recorded(
    answer: &CurrentExecutionProfileAnswer,
    point: &MssqlCurrentExecutionProfilePoint,
) -> Result<(CurrentExecutionProfileReport, Message)> {
    if !answer.is_valid()
        || !point.is_valid()
        || point.context != answer.result_context
        || point.observed_at != answer.observed_at
        || point.checked_until != answer.checked_until
        || point.binding != answer.binding
        || point.membership != answer.membership
        || CurrentExecutionProfileEvidence::from_point(point)? != answer.evidence
        || answer.profiles != point.profiles.availability()
    {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut mechanism_messages = Vec::new();
    for node in &answer.evidence.nodes {
        if node.rows_returned.uneven()
            && let (Some(minimum), Some(maximum)) = (&node.rows_returned.minimum, &node.rows_returned.maximum)
        {
            mechanism_messages.push(culprit_model::message!(
                "view.execution_profile.uneven",
                operator_id = digits(node.node_id),
                threads = node.rows_returned.observed,
                minimum = digits(minimum),
                maximum = digits(maximum)
            ));
        }
        if let Some(operator) = &node.operator
            && let Some(object) = &operator.object
        {
            mechanism_messages.push(culprit_model::message!(
                "view.execution_profile.operator",
                operator_id = digits(node.node_id),
                operator = culprit_model::format::escaped_preview(&operator.native_operator, 256).text,
                object = culprit_model::format::escaped_preview(object, 512).text
            ));
        }
        let waits = node
            .threads
            .iter()
            .filter_map(|thread| thread.endpoint_wait.as_ref())
            .map(|wait| wait.native_type.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for wait in waits {
            mechanism_messages.push(culprit_model::message!(
                "view.execution_profile.endpoint_wait",
                operator_id = digits(node.node_id),
                wait = culprit_model::format::escaped_preview(wait, 60).text
            ));
        }
    }
    mechanism_messages.extend(relational_inputs::mechanism_messages(&answer.evidence));
    if mechanism_messages.is_empty() {
        mechanism_messages.push(culprit_model::message!("view.execution_profile.no_pattern"));
    }
    let mut limitations = limitations(answer);
    match &point.profiles {
        MssqlExecutionProfiles::Unavailable { .. } => limitations.push(message!("view.execution_profile.unavailable")),
        MssqlExecutionProfiles::Observed { rows, operators, .. } => {
            if rows.is_empty() {
                limitations.push(message!("view.execution_profile.not_observed"));
            }
            if matches!(operators, MssqlExecutionOperators::Unavailable { .. }) {
                limitations.push(message!("view.execution_profile.plan_unavailable"));
            }
        }
    }
    let summary_message = summary(answer);
    let mut report = CurrentExecutionProfileReport {
        context: point.context.clone(),
        source_state: answer.source_state,
        evidence: answer.evidence.clone(),
        parallel_context: ParallelOperatorContext::from_point(point)?,
        summary: summary_message.render(),
        mechanisms: mechanism_messages.iter().map(Message::render).collect(),
        investigation: if relational_inputs::has_input(&answer.evidence) {
            message!("view.execution_profile.input.action")
        } else {
            message!("view.execution_profile.action")
        }
        .into(),
        verify: if relational_inputs::has_input(&answer.evidence) {
            message!("view.execution_profile.input.verify")
        } else {
            message!("view.execution_profile.verify")
        }
        .into(),
        limitations: limitations.into_iter().map(ReportText::from).collect(),
    };
    mechanism_messages.extend(operator_context::append(&mut report));
    let paragraph = Message::paragraph(std::iter::once(summary_message).chain(mechanism_messages).collect());
    Ok((report, paragraph))
}
pub fn summary(answer: &CurrentExecutionProfileAnswer) -> Message {
    match answer.profiles {
        ExecutionProfileAvailability::Unavailable { .. } => {
            culprit_model::message!("view.execution_profile.unavailable")
        }
        ExecutionProfileAvailability::NotObserved => culprit_model::message!("view.execution_profile.not_observed"),
        _ => culprit_model::message!(
            "view.execution_profile.summary",
            threads = answer.evidence.profile_rows,
            nodes = answer.evidence.profile_nodes
        ),
    }
}
pub(super) fn digits(value: impl ToString) -> MessageValue {
    MessageValue::Digits(value.to_string())
}
pub fn limitations(answer: &CurrentExecutionProfileAnswer) -> Vec<Message> {
    let evidence = &answer.evidence;
    let mut reasons = vec![
        message!("view.execution_profile.population"),
        message!("view.execution_profile.clocks"),
        message!("view.execution_profile.plan_context"),
        message!("view.execution_profile.caller"),
        message!("view.execution_profile.units"),
    ];
    reasons.extend(relational_inputs::limitations(evidence));
    if evidence.profiles_limited || evidence.tasks_limited {
        reasons.push(message!("view.execution_profile.limited"));
    }
    if evidence.nodes_limited {
        reasons.push(message!(
            "view.execution_profile.presentation_limited",
            count = MessageValue::Digits(MAX_PRESENTED_EXECUTION_NODES.to_string())
        ));
    }
    if evidence
        .nodes
        .iter()
        .flat_map(|node| &node.threads)
        .any(|thread| thread.task_context != ExecutionTaskContext::CheckedAtBounds)
    {
        reasons.push(message!("view.execution_profile.task_unverified"));
    }
    if evidence.nodes.iter().any(|node| {
        node.rows_returned.interpreted != node.rows_returned.observed
            || node.rows_read.interpreted != node.rows_read.observed
    }) {
        reasons.push(message!("view.execution_profile.counters_unknown"));
    }
    if answer.source_state == culprit_model::coverage::SourceState::Partial {
        reasons.push(message!("view.execution_profile.partial"));
    }
    reasons
}
mod operator_context;
mod relational_inputs;
