//! What can open an incident on every engine.
//!
//! Each kind is one constant beside its rule. Nothing in it has a default: a kind that doesn't say from when on it counts,
//! or who can be responsible, doesn't compile. A trouble that only one engine has answers
//! [`KnownCondition`](culprit_check_kit::own_conditions::KnownCondition) in that engine's own package.
use culprit_check_kit::incident_limit::{IncidentLimit, RecordedTrouble};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    derived_diagnosis::responsibility::Responsibility,
    diagnostic_revision::IncidentRecovery,
    recipes::{SharedTrigger, Trigger},
};

pub struct SharedIncident {
    /// Its name. Each engine says in its `questions.rs` what it asks about it.
    pub trigger: SharedTrigger,
    /// From when on it opens an incident. What a healthy database does all day has to stay below it.
    pub limit: IncidentLimit,
    /// Who or what can be responsible for it, what shows that, and what a reader is told as long as nobody is found.
    pub responsible: Responsibility,
    /// Whether it was a single moment, or how a later read shows that it's over.
    pub over: IncidentRecovery,
    /// Selects its name in the history of incidents, for a case whose evidence gives it no title of its own.
    pub name: &'static str,
}

impl SharedIncident {
    pub fn trouble(&self) -> RecordedTrouble {
        RecordedTrouble { limit: self.limit, responsible: self.responsible, trigger: Trigger::Shared(self.trigger) }
    }

    pub fn title(&self) -> Message {
        message!("view.incident_history.condition", kind = MessageValue::keyword(self.name))
    }
}
