//! What a role needs in this family to see the sessions of others and to end them.
use culprit_model::{i18n::Message, message};

pub fn all_sessions() -> Message {
    message!("incident.unanswered.postgres_family.all_sessions")
}

pub fn end_session() -> Message {
    message!("incident.unanswered.postgres_family.end_session")
}
