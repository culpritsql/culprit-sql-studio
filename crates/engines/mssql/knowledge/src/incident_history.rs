//! Explanations from retained answers and their recorded prerequisites.
use culprit_model::t;

pub fn temporary_resource_followup() -> String {
    t!("view.tempdb_question.next")
}

pub fn reused_execution_profile() -> (String, [String; 2]) {
    (
        t!("view.execution_profile.reuse_evidence"),
        [t!("view.relational_input_question.question"), t!("view.execution_profile.reused_input_context")],
    )
}

pub fn compilation_prerequisite() -> String {
    t!("view.incident_history.compilation.question")
}

pub fn output_retention() -> String {
    t!("view.output_grant_retention.recorded")
}
