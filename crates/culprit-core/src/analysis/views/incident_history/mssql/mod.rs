use super::*;
mod compilation;
mod relational_inputs;
mod temporary_resources;

pub(super) fn append(answer: &MssqlAnswer, reasons: &mut Vec<String>) {
    match answer {
        MssqlAnswer::TemporaryResources(value) => reasons.extend(temporary_resources::explain(value)),
        MssqlAnswer::QueryCompilation(value) => compilation::append(value, reasons),
        MssqlAnswer::RelationalInputs(value) => relational_inputs::append(value, reasons),
        MssqlAnswer::OutputGrantRetention(_) => reasons.push(t!("view.output_grant_retention.recorded")),
        MssqlAnswer::WorkerStarvation(value) => {
            reasons.push(crate::analysis::views::worker_starvation::summary(value));
            reasons.extend(crate::analysis::views::worker_starvation::limitations(&value.evidence));
        }
        MssqlAnswer::CurrentExecutionProfile(value) => {
            reasons.push(crate::analysis::views::current_execution_profile::summary(value));
            reasons.extend(crate::analysis::views::current_execution_profile::limitations(value));
        }
    }
}

pub(super) fn append_prerequisite(proof: &SourceReadPrerequisite, reasons: &mut Vec<String>) {
    if matches!(proof, SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedQueryHistoryFailure { .. })) {
        reasons.push(t!("view.incident_history.compilation.question"));
    }
}

pub(super) fn next_step(answer: &MssqlAnswer) -> Option<String> {
    matches!(answer, MssqlAnswer::TemporaryResources(_)).then(|| t!("view.tempdb_question.next"))
}

pub(super) fn reuse_evidence_label(question: MssqlQuestion) -> Option<String> {
    (question == MssqlQuestion::CurrentExecutionProfile).then(|| t!("view.execution_profile.reuse_evidence"))
}

pub(super) fn append_reuse(question: MssqlQuestion, reasons: &mut Vec<String>) -> bool {
    if question != MssqlQuestion::CurrentExecutionProfile {
        return false;
    }
    reasons.push(t!("view.relational_input_question.question"));
    reasons.push(t!("view.execution_profile.reused_input_context"));
    true
}
