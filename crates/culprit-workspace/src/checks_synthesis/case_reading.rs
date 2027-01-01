//! How the tests ask a case who took part, and what was said about their statements.
use culprit_checks::case::{CaseExplanation, JudgedExplanation};
use culprit_model::{
    derived_diagnosis::{DerivedAttributionStatus as Status, DerivedParticipantRole as Role},
    plan::DefinitionPayload,
};
use culprit_protocol::{
    ActivityWaitOwner,
    derived_diagnosis::{
        DerivedIncident,
        explanation::IncidentExplanation,
        participants::{
            DerivedActor, DerivedParticipant, DerivedParticipantStatement as Statement, DerivedParticipants,
        },
    },
};

/// Nobody but the session that keeps the old rows, which the row of the incident names itself. No statement is blamed.
pub(crate) fn only_the_retainer(incident: &DerivedIncident) {
    let [retainer] = incident.others()[..] else { panic!("{:?}", incident.taking_part()) };
    assert!(retainer.is(Role::Retainer) && retainer.session_id().is_some(), "{retainer:?}");
    assert_eq!(incident.case.status, Status::ActorOnly);
    assert!(incident.blames_no_statement());
}

/// What a reader would get if this answer were the only one.
pub(crate) fn judged(answer: &IncidentExplanation) -> JudgedExplanation {
    let mut case = CaseExplanation::default();
    case.add(answer.clone()).unwrap();
    case.judge(culprit_check_kit::test_support::ANYBODY)
}

pub(crate) trait TakingPart {
    fn taking_part(&self) -> &DerivedParticipants;

    fn with(&self, role: Role) -> Vec<&DerivedParticipant> {
        self.taking_part().entries.iter().filter(|one| one.is(role)).collect()
    }

    fn only(&self, role: Role) -> &DerivedParticipant {
        let [one] = self.with(role)[..] else { panic!("{role:?}: {:?}", self.taking_part()) };
        one
    }

    /// Everybody except those who only suffered.
    fn others(&self) -> Vec<&DerivedParticipant> {
        self.taking_part().entries.iter().filter(|one| one.all_roles().iter().any(|role| !role.is_victim())).collect()
    }

    fn session(&self, id: &str) -> &DerivedParticipant {
        let is_it = |one: &&DerivedParticipant| one.session_id().as_deref() == Some(id);
        self.taking_part().entries.iter().find(is_it).unwrap_or_else(|| panic!("{id}: {:?}", self.taking_part()))
    }

    /// Neither a proof nor a reason stands beside any statement.
    fn blames_no_statement(&self) -> bool {
        self.taking_part()
            .entries
            .iter()
            .flat_map(|one| &one.statements)
            .all(|known| !matches!(known, Statement::Supported { .. } | Statement::Responsible { .. }))
    }
}

impl TakingPart for DerivedParticipants {
    fn taking_part(&self) -> &DerivedParticipants {
        self
    }
}

impl TakingPart for IncidentExplanation {
    fn taking_part(&self) -> &DerivedParticipants {
        &self.participants
    }
}

impl TakingPart for JudgedExplanation {
    fn taking_part(&self) -> &DerivedParticipants {
        &self.explanation.participants
    }
}

impl TakingPart for DerivedIncident {
    fn taking_part(&self) -> &DerivedParticipants {
        &self.case.participants
    }
}

/// What was said about the case, whatever each sentence may be used for.
pub(crate) trait Claimed {
    fn claimed(&self) -> String;
}

impl Claimed for IncidentExplanation {
    fn claimed(&self) -> String {
        self.claims.iter().map(|(_, message)| message.render()).collect::<Vec<_>>().join("\n\n")
    }
}

impl Claimed for DerivedIncident {
    fn claimed(&self) -> String {
        self.case.claims.iter().map(|claim| claim.text.text()).collect::<Vec<_>>().join("\n\n")
    }
}

pub(crate) trait Ran {
    /// The server's number for it, also if nothing says that it's still the same session.
    fn session_id(&self) -> Option<String>;
    /// The text of its only statement, if anybody could read it.
    fn sql(&self) -> Option<&DefinitionPayload>;
    fn is_supported(&self) -> bool;
    /// It took part in a ring, and nobody blames it for that.
    fn is_in_ring(&self) -> bool;
    fn is_responsible(&self) -> bool;
}

impl Ran for DerivedParticipant {
    fn session_id(&self) -> Option<String> {
        match self.actor.as_ref()? {
            DerivedActor::WaitOwner(ActivityWaitOwner::Session { id, .. }) => Some(id.clone()),
            actor => actor.session().map(|session| session.id),
        }
    }

    fn sql(&self) -> Option<&DefinitionPayload> {
        assert!(self.statements.len() < 2, "{:?}", self.statements);
        self.statements.first().map(|known| &known.statement().sql).filter(|sql| sql.is_available())
    }

    fn is_supported(&self) -> bool {
        self.statements.iter().any(|known| matches!(known, Statement::Supported { .. }))
    }

    fn is_in_ring(&self) -> bool {
        self.statements.iter().any(|known| matches!(known, Statement::InRing { .. }))
    }

    fn is_responsible(&self) -> bool {
        self.statements.iter().any(|known| matches!(known, Statement::Responsible { .. }))
    }
}
