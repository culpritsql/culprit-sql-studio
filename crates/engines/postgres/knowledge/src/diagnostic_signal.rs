//! The transaction metadata mechanism is recorded by the PostgreSQL activity reader.
use crate::{facts::PostgresFact, family::rights::ALL_STATS, transaction_metadata::TransactionMetadataWait};
use culprit_check_kit::{
    incident_limit::{Extent, IncidentLimit, WaitLimit},
    own_signals::{
        DeclaredSignal, GeneralQuestion, OwnSignal, OwnWords, SeenInPoll, SeenWait, SeesSignals, SignalKind,
        SignalName, SignalWords, Unanswered, Unexplained,
    },
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, Result,
    error_detail::DeliveryProblem,
    i18n::{CatalogKey, Message, MessageValue},
    key, locate_error, message,
};
use culprit_protocol::{
    activity::{ActivityLock, ActivityPoint, NativeSessionDetails},
    blocking::Contended,
    diagnostic_revision::{AfterRestart, IncidentRecovery},
    diagnostic_scope::DiagnosticScope,
    own_focus::SeenByRead,
    recipes::{Asks, OwnCase},
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PostgresDiagnosticSignal {
    TransactionMetadataWait {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        mechanism: TransactionMetadataWait,
    },
}

const TRANSACTION_METADATA_WAIT: SignalKind<PostgresDiagnosticSignal> = SignalKind {
    opened_by: crate::questions::POLL,
    asks: Asks::Reads(&["postgres.transaction-metadata"]),
    // PostgreSQL doesn't measure this wait. So several sessions, or a second poll, have to show that it lasts.
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: crate::who::METADATA,
    names: &[],
    // A request waits, and no request survives the server's processes.
    over: IncidentRecovery::CompleteScope(AfterRestart::Over),
    shown_by: |wait| {
        let SeenWait::Of(class, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase) = wait
        else {
            return None;
        };
        TransactionMetadataWait::from_class(*class).map(|_| Extent::default())
    },
    words: SignalWords {
        name: || SignalName::Own(message!("view.transaction_metadata.title")),
        first_question: GeneralQuestion::Nothing,
        // Everybody who waits for the same kind of metadata waits for the same small part of shared memory.
        in_common: |signal| {
            Some(Cow::Borrowed(match signal.mechanism() {
                TransactionMetadataWait::Subtransaction => "subtransaction",
                TransactionMetadataWait::MultiXact => "multixact",
            }))
        },
        waits_for: |signal| Some(Contended::Shortage(signal.mechanism().class())),
        unanswered: Unanswered::AroundTheWait {
            waited: |signal| signal.mechanism().waited(),
            action: |signal| signal.mechanism().where_to_look(),
        },
    },
};

impl PostgresDiagnosticSignal {
    const NAME: &'static str = "TransactionMetadataWait";
    /// What opens a case of each kind, and what the collector asks about it.
    pub const CASES: &'static [OwnCase] = &[(Self::NAME, TRANSACTION_METADATA_WAIT.reads())];

    pub(crate) fn mechanism(&self) -> TransactionMetadataWait {
        let Self::TransactionMetadataWait { mechanism, .. } = self;
        *mechanism
    }

    pub(crate) fn observed_wait<S, L>(point: &ActivityPoint<S, L>) -> Option<TransactionMetadataWait> {
        let class = point.request_wait()?.class?;
        (TRANSACTION_METADATA_WAIT.shown_by)(&SeenWait::Of(class, point.scope))?;
        TransactionMetadataWait::from_class(class)
    }

    pub(crate) fn request<S, L>(point: &ActivityPoint<S, L>) -> Option<Self> {
        let mechanism = Self::observed_wait(point)?;
        Some(Self::TransactionMetadataWait {
            key: point.key.clone(),
            statement_identity: point.statement_identity.clone(),
            mechanism,
        })
    }

    pub(crate) fn metadata_participant(&self) -> Option<(&ActivityKey, &NativeIdentity, TransactionMetadataWait)> {
        let Self::TransactionMetadataWait { key, statement_identity, mechanism } = self;
        Some((key, statement_identity.as_ref()?, *mechanism))
    }
}

impl TransactionMetadataWait {
    pub(crate) fn waited(self) -> CatalogKey<'static> {
        match self {
            Self::Subtransaction => key!("view.transaction_metadata.subtransaction.waited"),
            Self::MultiXact => key!("view.transaction_metadata.multixact.waited"),
        }
    }

    /// What a person can look at without Culprit's answer. Every login sees the counters, but not what others run.
    fn where_to_look(self) -> Message {
        let right = ALL_STATS.iter().map(ToString::to_string).collect::<Vec<_>>().join(" + ");
        let right = MessageValue::name(&right);
        match self {
            Self::Subtransaction => message!("view.transaction_metadata.subtransaction.unanswered", right = right),
            Self::MultiXact => message!("view.transaction_metadata.multixact.unanswered", right = right),
        }
    }
}

impl<Row, Focus, Actor, Original, Conflicts, Replay, S, L> SeesSignals<ActivityPoint<S, L>>
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    type Signal = PostgresDiagnosticSignal;

    fn seen_in(request: &ActivityPoint<S, L>) -> Vec<Self::Signal> {
        PostgresDiagnosticSignal::request(request).into_iter().collect()
    }
}

impl DeclaredSignal for PostgresDiagnosticSignal {
    fn kind(&self) -> (&'static str, &'static SignalKind<Self>) {
        let Self::TransactionMetadataWait { .. } = self;
        (Self::NAME, &TRANSACTION_METADATA_WAIT)
    }
}

impl OwnSignal for PostgresDiagnosticSignal {
    fn is_valid(&self) -> bool {
        let Self::TransactionMetadataWait { key, statement_identity, .. } = self;
        key.is_valid() && key.request.is_some() && statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
    }

    fn activity_key(&self) -> &ActivityKey {
        let Self::TransactionMetadataWait { key, .. } = self;
        key
    }

    fn general_question(&self) -> GeneralQuestion {
        self.kind().1.words.first_question
    }

    /// The poll itself shows the wait.
    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        let Self::TransactionMetadataWait { .. } = self;
        None
    }

    fn fits_scope<Source>(&self, _: &DiagnosticScope<Source>) -> bool {
        let Self::TransactionMetadataWait { .. } = self;
        true
    }

    fn unanswered<N: NativeSessionDetails, L: ActivityLock, Source>(
        &self,
        _: Unexplained<'_>,
        seen: Option<SeenInPoll<'_, N, L, Source>>,
    ) -> Result<OwnWords> {
        let words = self.kind().1.words.unanswered.words(self, seen);
        words.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    /// Its question is a read of its own, which names what it lacked.
    fn missing_right(&self) -> Option<Message> {
        let Self::TransactionMetadataWait { .. } = self;
        None
    }

    fn name(&self) -> SignalName {
        (self.kind().1.words.name)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::saved_signals;
    use culprit_model::NativeActivityIdentity;
    use culprit_protocol::DiagnosticLifecycle;
    use std::convert::Infallible;

    /// Nobody may see an incident without a word about its cause, or without something that helps before the answer.
    #[test]
    fn every_signal_says_that_its_cause_is_unknown_and_where_to_look() {
        let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "2020-01-01T05:00:00Z".into() };
        let key = || ActivityKey { session: named("7"), request: Some(named("statement")), transaction: None };
        let wait = |mechanism| PostgresDiagnosticSignal::TransactionMetadataWait {
            key: key(),
            statement_identity: None,
            mechanism,
        };
        let says = |signal: &PostgresDiagnosticSignal, lifecycle| {
            let case = Unexplained { issue: None, lifecycle };
            let words =
                signal.unanswered(case, None::<SeenInPoll<'_, Infallible, Infallible, ()>>).unwrap().alone(case);
            assert!(words.victim_summary.is_none() && words.claims.is_empty(), "nothing else is known");
            let [cause] = words.limitations.as_slice() else { panic!("{:?}", words.limitations) };
            (cause.render(), words.action.unwrap().render())
        };
        for signal in [wait(TransactionMetadataWait::Subtransaction), wait(TransactionMetadataWait::MultiXact)] {
            // A new signal gets its case here, and a place in the list above.
            let looks_for = match &signal {
                PostgresDiagnosticSignal::TransactionMetadataWait { mechanism, .. } => match mechanism {
                    TransactionMetadataWait::Subtransaction => "savepoints",
                    TransactionMetadataWait::MultiXact => "lock the same rows",
                },
            };
            let (cause, action) = says(&signal, DiagnosticLifecycle::Active);
            assert_eq!(cause, "The cause of this wait is not known yet.");
            assert!(action.contains(looks_for) && action.contains("A login with pg_read_all_stats sees"), "{action}");
            let (over, still) = says(&signal, DiagnosticLifecycle::Resolved);
            assert_eq!((over.as_str(), still), ("The wait has ended. Its cause is unknown.", action));
        }
    }

    #[test]
    fn a_wait_for_transaction_metadata_belongs_to_a_request_that_the_server_named() {
        let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "2020-01-01T05:00:00Z".into() };
        let valid = |session: &str, request: Option<&str>, statement: Option<&str>| {
            PostgresDiagnosticSignal::TransactionMetadataWait {
                key: ActivityKey { session: named(session), request: request.map(named), transaction: None },
                statement_identity: statement.map(NativeIdentity::new),
                mechanism: TransactionMetadataWait::Subtransaction,
            }
            .is_valid()
        };
        assert!(valid("7", Some("statement"), Some("native statement")));
        assert!(valid("7", Some("statement"), None), "the server can name a request without its statement");
        assert!(!valid("", Some("statement"), None), "a session without a name");
        assert!(!valid("7", None, None), "only a request waits for it");
        assert!(!valid("7", Some("statement"), Some("")), "a statement without a name");
    }

    /// Reports and open cases have them like this.
    #[test]
    fn every_signal_keeps_its_saved_form() {
        saved_signals::<PostgresDiagnosticSignal>(
            PostgresDiagnosticSignal::CASES,
            include_str!("diagnostic_signal/saved.jsonl"),
        );
    }
}
