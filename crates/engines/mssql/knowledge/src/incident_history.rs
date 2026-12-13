//! Explanations from retained answers and their recorded prerequisites.
use culprit_model::{i18n::Message, message};

pub fn temporary_resource_followup() -> Message {
    message!("view.tempdb_question.next")
}

pub fn reused_execution_profile() -> (Message, [Message; 2]) {
    (
        message!("view.execution_profile.reuse_evidence"),
        [message!("view.relational_input_question.question"), message!("view.execution_profile.reused_input_context")],
    )
}

pub fn compilation_prerequisite() -> Message {
    message!("view.incident_history.compilation.question")
}

pub fn output_retention() -> Message {
    message!("view.output_grant_retention.recorded")
}
