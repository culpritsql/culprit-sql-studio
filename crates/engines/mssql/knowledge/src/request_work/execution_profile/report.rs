//! Descriptive interpretation of SQL Server operator and task evidence at one authenticated point.

use super::{
    CurrentExecutionProfileEvidence, ExecutionFocus, ExecutionProfileAvailability, ExecutionTaskContext,
    MAX_PRESENTED_EXECUTION_NODES, MssqlCurrentExecutionProfilePoint, MssqlExecutionOperators, MssqlExecutionProfiles,
    MssqlExecutionProfilesUnavailable, ParallelOperatorContext,
};
use crate::request_work::original::MssqlRunsMissing;
use culprit_model::{
    Result, SourceState,
    error_detail::CollectionStop,
    i18n::{Message, MessageValue, ReportText},
    locate_error, message,
};

mod operator_context;
mod relational_inputs;

/// Keep recorded messages through both the standalone report and its retained explanation.
pub(crate) struct ExecutionProfileExplanation {
    pub parallel_context: ParallelOperatorContext,
    pub summary: Message,
    pub mechanisms: Vec<Message>,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<Message>,
}

impl CurrentExecutionProfileEvidence {
    pub(crate) fn incident_history_words(
        &self,
        profiles: ExecutionProfileAvailability,
        source_state: SourceState,
    ) -> impl Iterator<Item = Message> {
        std::iter::once(summary(self, profiles)).chain(limitations(self, profiles, source_state))
    }

    pub(crate) fn explain<Focus: ExecutionFocus>(
        &self,
        point: &MssqlCurrentExecutionProfilePoint<Focus>,
        source_state: SourceState,
    ) -> Result<ExecutionProfileExplanation> {
        if Self::from_point(point)? != *self {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let parallel_context = ParallelOperatorContext::from_point(point)?;
        Ok(self.describe(&point.profiles, source_state, parallel_context))
    }

    fn describe(
        &self,
        profiles: &MssqlExecutionProfiles,
        source_state: SourceState,
        parallel_context: ParallelOperatorContext,
    ) -> ExecutionProfileExplanation {
        let (investigation, verify) = if relational_inputs::has_input(self) {
            (message!("view.execution_profile.input.action"), message!("view.execution_profile.input.verify"))
        } else {
            (message!("view.execution_profile.action"), message!("view.execution_profile.verify"))
        };
        let mut explanation = ExecutionProfileExplanation {
            parallel_context,
            summary: summary(self, profiles.availability()),
            mechanisms: mechanisms(self),
            investigation: investigation.into(),
            verify: verify.into(),
            limitations: limitations(self, profiles.availability(), source_state),
        };
        append_availability(profiles, &mut explanation.limitations);
        operator_context::append(self, &mut explanation);
        explanation
    }
}

fn mechanisms(evidence: &CurrentExecutionProfileEvidence) -> Vec<Message> {
    let mut messages = Vec::new();
    for node in &evidence.nodes {
        if node.rows_returned.uneven()
            && let (Some(minimum), Some(maximum)) = (node.rows_returned.minimum, node.rows_returned.maximum)
        {
            messages.push(culprit_model::message!(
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
            messages.push(operator_message(node.node_id, &operator.native_operator, object));
        }
        let waits = node
            .threads
            .iter()
            .filter_map(|thread| thread.endpoint_wait.as_ref())
            .map(|wait| wait.native_type.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for wait in waits {
            messages.push(culprit_model::message!(
                "view.execution_profile.endpoint_wait",
                operator_id = digits(node.node_id),
                wait = culprit_model::format::escaped_preview(wait, 60).text
            ));
        }
    }
    messages.extend(relational_inputs::mechanism_messages(evidence));
    if messages.is_empty() {
        messages.push(culprit_model::message!("view.execution_profile.no_pattern"));
    }
    messages
}

fn append_availability(profiles: &MssqlExecutionProfiles, limitations: &mut Vec<Message>) {
    match profiles {
        MssqlExecutionProfiles::Unavailable { reason } => limitations.push(unavailable(*reason)),
        MssqlExecutionProfiles::Observed { rows, operators, .. } => {
            if rows.is_empty() {
                limitations.push(message!("view.execution_profile.not_observed"));
            }
            if matches!(operators, MssqlExecutionOperators::Unavailable { .. }) {
                limitations.push(message!("view.execution_profile.plan_unavailable"));
            }
        }
    }
}

fn summary(evidence: &CurrentExecutionProfileEvidence, profiles: ExecutionProfileAvailability) -> Message {
    match profiles {
        ExecutionProfileAvailability::Unavailable { reason } => unavailable(reason),
        ExecutionProfileAvailability::NotObserved => culprit_model::message!("view.execution_profile.not_observed"),
        _ => culprit_model::message!(
            "view.execution_profile.summary",
            threads = evidence.profile_rows,
            nodes = evidence.profile_nodes
        ),
    }
}

fn unavailable(reason: MssqlExecutionProfilesUnavailable) -> Message {
    if reason == MssqlExecutionProfilesUnavailable::PermissionDenied {
        message!("view.execution_profile.denied")
    } else {
        message!("view.execution_profile.unavailable")
    }
}

fn operator_message(node_id: u32, native_operator: &str, object: &str) -> Message {
    message!(
        "view.execution_profile.operator",
        operator_id = digits(node_id),
        operator = culprit_model::format::escaped_preview(native_operator, 256).text,
        object = culprit_model::format::escaped_preview(object, 512).text
    )
}

fn digits(value: impl ToString) -> MessageValue {
    MessageValue::Digits(value.to_string())
}

fn limitations(
    evidence: &CurrentExecutionProfileEvidence,
    profiles: ExecutionProfileAvailability,
    source_state: SourceState,
) -> Vec<Message> {
    let mut reasons = Vec::new();
    if evidence.no_finished_run {
        reasons.push(crate::request_work::no_finished_run());
    }
    reasons.extend(evidence.runs_missing.iter().flat_map(MssqlRunsMissing::words));
    reasons.extend([
        message!("view.execution_profile.population"),
        message!("view.execution_profile.clocks"),
        message!("view.execution_profile.plan_context"),
        message!("view.execution_profile.caller"),
        message!("view.execution_profile.units"),
    ]);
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
    let denied =
        ExecutionProfileAvailability::Unavailable { reason: MssqlExecutionProfilesUnavailable::PermissionDenied };
    if evidence.workers_hidden {
        reasons.push(message!("view.execution_profile.workers_hidden"));
    }
    if evidence.workers_hidden || profiles == denied {
        reasons.push(crate::activity::reads::visibility::missing_right());
    }
    if !evidence.workers_hidden
        && evidence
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
    if source_state == SourceState::Partial {
        reasons.push(message!("view.execution_profile.partial"));
    }
    reasons
}

#[cfg(test)]
mod tests;
