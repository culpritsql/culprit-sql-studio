//! How an incident that every engine can have is declared.
//!
//! Each kind is one constant beside its rule. Nothing in it has a default: a kind that doesn't say from when on it counts,
//! or who can be responsible, doesn't compile. What only one engine has is a
//! [`DeclaredIncident`](crate::declared_incident::DeclaredIncident) in that engine's own package.
use crate::incident_limit::{DeclaredTrouble, IncidentLimit};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    derived_diagnosis::responsibility::Responsibility,
    diagnostic_revision::{IncidentRecovery, TroubleOf},
    recipes::{SharedTrigger, Trigger},
};

#[derive(Clone, Copy, Debug)]
pub struct SharedIncident {
    pub of: TroubleOf,
    /// Its name. Each engine says in its `questions.rs` what it asks about it.
    pub trigger: SharedTrigger,
    /// From when on it opens an incident. What a healthy database does all day has to stay below it.
    pub limit: IncidentLimit,
    /// Who or what can be responsible for it, what shows that, and what a reader is told as long as nobody is found.
    pub responsible: Responsibility,
    /// Whether it was a single moment, or how a later read shows that it's over.
    pub over: IncidentRecovery,
    pub name: NameInHistory,
}

/// What the history of incidents calls a case.
#[derive(Clone, Copy, Debug)]
pub enum NameInHistory {
    /// This one of the names in `view.incident_history.condition`. A test looks for one that isn't there.
    Kind(&'static str),
    ItsEvidenceHasOne,
}

impl SharedIncident {
    pub fn trouble(&self) -> DeclaredTrouble {
        let Self { of, trigger, limit, responsible, over, name: _ } = *self;
        DeclaredTrouble { of, limit, responsible, trigger: Trigger::Shared(trigger), over }
    }

    pub fn title(&self) -> Message {
        let kind = match self.name {
            NameInHistory::Kind(name) => name,
            NameInHistory::ItsEvidenceHasOne => "other",
        };
        message!("view.incident_history.condition", kind = MessageValue::keyword(kind))
    }
}
