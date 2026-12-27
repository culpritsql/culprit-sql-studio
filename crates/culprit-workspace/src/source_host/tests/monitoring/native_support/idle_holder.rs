//! What is known of a session that has a lock and runs nothing. That depends on what its server shows, so each live test
//! says it, and both the archived case and the pages that a person reads are held to the same.

use super::*;
use crate::checks_synthesis::case_reading::{Ran, TakingPart};
use culprit_model::{
    NativeActivityIdentity,
    derived_diagnosis::{
        AnsweredStatementKind, DerivedAttributionStatus, DerivedLockBasis, DerivedParticipantRole as Role,
    },
};
use culprit_protocol::derived_diagnosis::participants::{
    DerivedActor, DerivedParticipantStatement as Statement, DerivedStatementSupport,
};

pub(in crate::source_host::tests::monitoring) struct IdleHolder<'a> {
    pub(in crate::source_host::tests::monitoring) session: &'a NativeActivityIdentity,
    /// A part of the text of what it ran last.
    pub(in crate::source_host::tests::monitoring) last: &'a str,
    pub(in crate::source_host::tests::monitoring) known: KnownOfHolder,
}

#[derive(Clone, Copy)]
pub(in crate::source_host::tests::monitoring) enum KnownOfHolder {
    /// The session. What it ran last is shown, and nothing says that it took the lock.
    OnlyTheSession,
    /// Also that its transaction began with what it ran last. So one of the statements in there took the lock, and nobody
    /// knows which one.
    ItsLastRequest,
}

impl IdleHolder<'_> {
    pub(super) fn status(&self) -> DerivedAttributionStatus {
        match self.known {
            KnownOfHolder::OnlyTheSession => DerivedAttributionStatus::ActorOnly,
            KnownOfHolder::ItsLastRequest => DerivedAttributionStatus::CandidatesOnly,
        }
    }

    /// Whose statement the list of answers shows, and as what: one that may be responsible comes before the one that waited.
    pub(super) fn first_statement<'s>(&'s self, waiter: &'s str) -> (&'s str, AnsweredStatementKind) {
        match self.known {
            KnownOfHolder::OnlyTheSession => (waiter, AnsweredStatementKind::Suffered),
            KnownOfHolder::ItsLastRequest => (&self.session.id, AnsweredStatementKind::Supported),
        }
    }

    pub(super) fn words(&self) -> &'static [&'static str] {
        match self.known {
            KnownOfHolder::OnlyTheSession => &[
                "Who is responsible is known. Which of its statements it was isn't.",
                "This statement waited, failed or was slow.",
            ],
            KnownOfHolder::ItsLastRequest => &[
                "Statements that may be responsible are known. None of them is confirmed.",
                "This statement may be responsible.",
                "The transaction began in this request, which has ended, so one of its statements took the lock.",
            ],
        }
    }

    /// The case names this session, and no statement without a reason. None is ever called responsible.
    pub(super) fn is_named_in(&self, incident: &DerivedIncident) {
        assert_eq!(incident.case.status, self.status());
        let holder = incident.only(Role::HeadBlocker);
        assert_eq!(holder.actor.as_ref().and_then(DerivedActor::session).as_ref(), Some(self.session));
        match self.known {
            KnownOfHolder::OnlyTheSession => {
                assert!(
                    incident.blames_no_statement(),
                    "an idle owner's previous SQL never becomes acquiring-query proof"
                );
                let is_context = |known: &Statement| matches!(known, Statement::Previous { .. });
                assert!(holder.statements.iter().all(is_context), "{:#?}", holder.statements);
            }
            KnownOfHolder::ItsLastRequest => {
                assert!(holder.is_supported(), "{:#?}", holder.statements);
                for known in &holder.statements {
                    let text = known.statement().sql.shown_text().unwrap();
                    assert!(text.contains(self.last), "it ran something else last: {text}");
                    assert!(!matches!(known, Statement::Supported { .. }) || began_with(known), "{known:#?}");
                }
                for one in &incident.taking_part().entries {
                    assert!(!one.is_responsible(), "{one:#?}");
                    assert!(!one.is_supported() || one.session_id() == holder.session_id(), "{one:#?}");
                }
            }
        }
    }
}

/// The reason is that the transaction began with it, and that is a conclusion: nobody read the list of locks.
fn began_with(known: &Statement) -> bool {
    let basis = DerivedLockBasis::ConcludedFromTransaction;
    let Statement::Supported { support, .. } = known else { return false };
    support.iter().any(|reason| reason.why == DerivedStatementSupport::InLastRequest { basis })
}
