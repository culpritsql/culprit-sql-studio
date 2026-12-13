//! Render one typed operator/task context. Endpoints are independent; no active-operator or skew detector.
use super::{CurrentExecutionProfileReport, digits};
use culprit_model::format;
use culprit_model::i18n::Message;
use culprit_model::plan::DefinitionPayload;
use culprit_model::{
    i18n::{MessageValue, ReportText},
    message,
};
use culprit_mssql::request_work::execution_profile::{
    ExecutionTaskWaitKind, ParallelOperatorContextGap, ParallelOperatorObservation,
};
use std::collections::BTreeSet;
pub(super) fn append(report: &mut CurrentExecutionProfileReport) -> Vec<Message> {
    let (kinds, messages) = append_observations(report);
    report.mechanisms.extend(messages.iter().map(Message::render));
    if !report.parallel_context.observations.is_empty() {
        report.limitations.push(ReportText::from(message!("view.execution_profile.operator_context.independent")));
        report.limitations.push(ReportText::from(message!("view.execution_profile.operator_context.not_skew")));
    }
    append_actions(report, kinds);
    for gap in &report.parallel_context.gaps {
        report.limitations.push(ReportText::from(message!(
            "view.execution_profile.operator_context.gap",
            reason = MessageValue::keyword(gap_key(*gap))
        )));
    }
    messages
}
fn append_observations(report: &CurrentExecutionProfileReport) -> (BTreeSet<ExecutionTaskWaitKind>, Vec<Message>) {
    let mut kinds = BTreeSet::new();
    let mut messages = Vec::new();
    let mut described_nodes = BTreeSet::new();
    let already_named = report
        .evidence
        .nodes
        .iter()
        .filter(|node| node.operator.as_ref().is_some_and(|operator| operator.object.is_some()))
        .map(|node| node.node_id)
        .collect::<BTreeSet<_>>();
    for observation in &report.parallel_context.observations {
        let key = match observation.kind {
            ExecutionTaskWaitKind::BufferRead => "read",
            ExecutionTaskWaitKind::NativeLock => "lock",
            ExecutionTaskWaitKind::ExchangeSynchronization => continue,
        };
        kinds.insert(observation.kind);
        append_point(observation, key, &mut messages);
        if described_nodes.insert(observation.node_id) {
            if !already_named.contains(&observation.node_id)
                && let Some(object) = &observation.operator.object
            {
                messages.push(culprit_model::message!(
                    "view.execution_profile.operator",
                    operator_id = digits(observation.node_id),
                    operator = format::escaped_preview(&observation.operator.native_operator, 256).text,
                    object = format::escaped_preview(object, 512).text
                ));
            }
            append_predicate(observation, &mut messages);
        }
    }
    (kinds, messages)
}
fn append_actions(report: &mut CurrentExecutionProfileReport, kinds: BTreeSet<ExecutionTaskWaitKind>) {
    for kind in kinds {
        let (action, verify) = match kind {
            ExecutionTaskWaitKind::BufferRead => (
                message!("view.execution_profile.operator_context.read_action"),
                message!("view.execution_profile.operator_context.read_verify"),
            ),
            ExecutionTaskWaitKind::NativeLock => (
                message!("view.execution_profile.operator_context.lock_action"),
                message!("view.execution_profile.operator_context.lock_verify"),
            ),
            ExecutionTaskWaitKind::ExchangeSynchronization => continue,
        };
        report.investigation.append_paragraph(action);
        report.verify.append_paragraph(verify);
    }
}

fn append_point(observation: &ParallelOperatorObservation, key: &'static str, messages: &mut Vec<Message>) {
    use culprit_model::i18n::MessageValue;
    messages.push(culprit_model::message!(
        "view.execution_profile.operator_context.point",
        operator_id = digits(observation.node_id),
        thread = digits(observation.thread_id),
        kind = MessageValue::keyword(key),
        profile_from = MessageValue::Timestamp(observation.profile_observed_from.as_str().to_string()),
        profile_until = MessageValue::Timestamp(observation.profile_observed_until.as_str().to_string()),
        task_at = MessageValue::Timestamp(observation.task_observed_at.as_str().to_string())
    ));
    if let Some(reads) = &observation.physical_reads {
        messages.push(culprit_model::message!(
            "view.execution_profile.operator_context.reads",
            operator_id = digits(observation.node_id),
            thread = digits(observation.thread_id),
            reads = digits(reads)
        ));
    }
    if observation.read_more_than_returned() {
        messages.push(culprit_model::message!(
            "view.execution_profile.operator_context.read_output",
            operator_id = digits(observation.node_id),
            thread = digits(observation.thread_id),
            read = digits(observation.rows_read.clone().unwrap()),
            returned = digits(observation.rows_returned.clone().unwrap())
        ));
    }
}

fn append_predicate(observation: &ParallelOperatorObservation, messages: &mut Vec<Message>) {
    for payload in [&observation.operator.predicate, &observation.operator.seek_predicate] {
        if let DefinitionPayload::Available { text, .. } = payload {
            messages.push(culprit_model::message!(
                "view.execution_profile.operator_context.predicate",
                operator_id = digits(observation.node_id),
                predicate = format::escaped_preview(text, 256).text
            ));
        }
    }
}
fn gap_key(gap: ParallelOperatorContextGap) -> &'static str {
    match gap {
        ParallelOperatorContextGap::ParticipantChanged => "participant",
        ParallelOperatorContextGap::ProfilesUnavailable => "profiles",
        ParallelOperatorContextGap::LimitedProfiles => "profile-limit",
        ParallelOperatorContextGap::LimitedTasks => "task-limit",
        ParallelOperatorContextGap::PlanUnavailable => "plan",
        ParallelOperatorContextGap::SerialOrUnknownTopology => "serial",
        ParallelOperatorContextGap::InsufficientCheckedTasks => "few-tasks",
        ParallelOperatorContextGap::UnverifiedTask => "task",
        ParallelOperatorContextGap::UnsupportedWait => "wait",
        ParallelOperatorContextGap::NoObservedPhysicalReads => "no-read-count",
        ParallelOperatorContextGap::UnknownWorkCounters => "counters",
        ParallelOperatorContextGap::MultipleProfiledOperators => "many-nodes",
        ParallelOperatorContextGap::BlockingOwnerIdentityUnavailable => "blocker",
        ParallelOperatorContextGap::ExchangeCauseUnavailable => "exchange",
        ParallelOperatorContextGap::PresentationLimited => "presentation",
    }
}
