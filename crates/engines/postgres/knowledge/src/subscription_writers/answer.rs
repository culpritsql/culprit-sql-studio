//! Who else writes to the tables of the stopped subscription, as an incident tells it.
use super::{
    OtherSubscription, SUBSCRIPTION_WRITERS_SOURCE, SharedTables, SubscriptionWriters, WritingSession, invalid,
};
use culprit_model::{
    ActivityKey, Result, SourceState,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    i18n::{Message, MessageValue},
    locate_error, message,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{
            DerivedActor, DerivedHolding, DerivedParticipant, DerivedParticipantStatement, DerivedSighting,
            DerivedStatement, DerivedWhen,
        },
    },
    source_read::{ReadAuthority, SeenWork, SnapshotReceipts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SubscriptionWritersAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    pub observation: DiagnosticEvidenceRef,
    pub writers: SubscriptionWriters,
}

impl SeenWork for SubscriptionWritersAnswer {
    /// It is about a subscription, and not about one session that somebody asked for.
    fn saw_work_at(&self) -> Option<&str> {
        None
    }
}

impl SubscriptionWritersAnswer {
    pub fn from_row(
        read: SnapshotReceipts,
        (observation, writers): (&DiagnosticEvidenceRef, &SubscriptionWriters),
    ) -> Result<Self> {
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            observation: observation.clone(),
            writers: writers.clone(),
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(invalid()))
    }

    pub fn is_valid(&self) -> bool {
        let authority = ReadAuthority::Local;
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && self.result.admits_operational_singleton(
                SUBSCRIPTION_WRITERS_SOURCE,
                self.source_state,
                Some(&self.observation),
            )
            && self
                .observation
                .singleton_operational_key(SUBSCRIPTION_WRITERS_SOURCE)
                .is_some_and(|key| self.writers.key().is_ok_and(|own| own == key))
            && self.writers.matches_read(&self.result_context)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.basis, &self.observation].into_iter()
    }

    /// What is known of the row first. Then the other subscriptions, whose work it is to fill these tables, and the sessions,
    /// those with the oldest transaction before the others.
    pub fn words(&self) -> Vec<Message> {
        self.writers.words()
    }

    pub fn retained_explanation(&self) -> Result<IncidentExplanation> {
        let mut incident = IncidentExplanation::default();
        for writer in &self.writers.sessions {
            incident.participants.add(self.contributor(writer)?)?;
        }
        incident.claim(DerivedClaimKind::Observed, SubscriptionWriters::about_the_row());
        for sentence in self.writers.candidates() {
            incident.claim(DerivedClaimKind::Supports, sentence);
        }
        if self.writers.sessions.is_empty() {
            incident.add_limitation(self.writers.nobody());
        }
        Ok(incident)
    }

    fn contributor(&self, writer: &WritingSession) -> Result<DerivedParticipant> {
        let when = DerivedWhen::look(&self.writers.observed_at);
        let key = ActivityKey { session: writer.session.clone(), request: None, transaction: None };
        let mut session = DerivedParticipant::new(Some(DerivedActor::Activity(key)), when, [Role::Contributor])
            .reported_by(Some(writer.client.clone()), self.observation.clone());
        session.sightings.push(DerivedSighting::new(&self.writers.observed_at, None, self.observation.clone()));
        if let Some(statement) = &writer.statement {
            let statement = DerivedStatement::new(statement.clone());
            session.statements.push(DerivedParticipantStatement::Current { statement });
        }
        Ok(session.holding(DerivedHolding::OnAffectedObject))
    }
}

impl SubscriptionWriters {
    pub(super) fn words(&self) -> Vec<Message> {
        let mut words = vec![Self::about_the_row()];
        words.extend(self.candidates());
        if self.sessions.is_empty() {
            words.push(self.nobody());
        }
        words
    }

    fn about_the_row() -> Message {
        message!("incident.pg_subscription.writers.row")
    }

    /// Everybody who can have written the row, and that nothing shows which one it was if there are several. The worker of
    /// another subscription doesn't count beside it.
    fn candidates(&self) -> Vec<Message> {
        let subscriptions = self.subscriptions.iter().map(OtherSubscription::sentence);
        let mut words: Vec<_> = subscriptions.chain(self.sessions.iter().map(WritingSession::sentence)).collect();
        let is_named = |name: &String| self.subscriptions.iter().any(|other| other.name == *name);
        let workers = self.sessions.iter().filter(|writer| writer.subscription.as_ref().is_some_and(is_named)).count();
        let count = words.len() - workers;
        words.extend((count > 1).then(|| message!("incident.pg_subscription.writers.which", n = count)));
        words
    }

    fn nobody(&self) -> Message {
        message!(
            "incident.pg_subscription.writers.nobody",
            at = MessageValue::Timestamp(self.observed_at.clone()),
            name = &self.subscription.name
        )
    }
}

impl WritingSession {
    /// Its worker says which subscription it is. Any other session has a login, an application and a host.
    fn sentence(&self) -> Message {
        let (tables, more) = self.tables.said();
        let since = MessageValue::Timestamp(self.transaction_began_at.clone());
        match &self.subscription {
            Some(other) => message!(
                "incident.pg_subscription.writers.worker",
                name = other,
                since = since,
                tables = tables,
                more = more
            ),
            None => message!(
                "incident.pg_subscription.writers.session",
                who = MessageValue::name(&self.who()),
                pid = &self.session.id,
                since = since,
                tables = tables,
                more = more
            ),
        }
    }

    fn who(&self) -> String {
        let named = |name: &Option<culprit_model::ClientName>| {
            name.as_deref().filter(|name| !name.trim().is_empty()).map(str::to_owned)
        };
        let client = &self.client;
        let login = named(&client.user).map(|login| match named(&client.host) {
            Some(host) => format!("{login}@{host}"),
            None => login,
        });
        let known: Vec<_> = [named(&client.application), login].into_iter().flatten().collect();
        if known.is_empty() { self.session.id.clone() } else { known.join(", ") }
    }
}

impl OtherSubscription {
    pub(super) fn sentence(&self) -> Message {
        let (tables, more) = self.tables.said();
        let state = MessageValue::keyword(if self.is_enabled { "on" } else { "off" });
        message!(
            "incident.pg_subscription.writers.other",
            name = &self.name,
            tables = tables,
            more = more,
            state = state
        )
    }
}

impl SharedTables {
    fn said(&self) -> (MessageValue, u32) {
        let named = if self.names.is_empty() { "?".to_owned() } else { self.names.join(", ") };
        (MessageValue::name(&named), self.count - self.names.len() as u32)
    }
}
