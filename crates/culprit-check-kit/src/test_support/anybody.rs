//! A rule for the tests of what a case says, whatever the investigation is.
use culprit_model::{derived_diagnosis::DerivedPartKind, message};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};

/// Everybody can be responsible, and everything shows it.
pub const ANYBODY: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Statement(StatementEvidence::RunningTask),
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Statement(StatementEvidence::AskedForIt),
        Suspect::Part(DerivedPartKind::Job, PartEvidence::RanAsParticipant),
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::RanAsParticipant),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
        Suspect::Part(DerivedPartKind::Application, PartEvidence::Listed),
        Suspect::Part(DerivedPartKind::Login, PartEvidence::Likely),
    ],
    unknown: || message!("view.case.who.lock"),
};
