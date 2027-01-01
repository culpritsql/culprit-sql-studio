//! Who and what took part in one case, what each participant did and ran, and who waited for whom.
//!
//! A participant is a session, a transaction, or a statement that only the query history knows. A session that is known
//! to block never lends the SQL it runs now to the cause: what is known of a statement has a type of its own. What is
//! responsible without being a statement or a session, such as a job or a limit, is a [`ResponsiblePart`].
//!
//! Every engine uses these types. Its owner decides when its evidence is one of the proofs, and `culprit-checks` decides
//! who has which role, what two readings amount to and what is confirmed. Nothing here does.
use super::{
    responsibility::{NamedSession, SeenSession, SeenStatement, WhenItRan},
    valid_derived_utc as utc,
    validation::valid_receipts,
};
use crate::{
    ActivityWaitOwner, DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceOrigin, NativeRecordIdentity,
    UnknownWaitOwner,
    activity::{ActivitySession as _, CountedWaiters, NativeSessionDetails, RequestPoint},
    blocking::Contended,
};
use culprit_model::{
    ActivityKey, CaptureIdentity, ClientName, Counter, Result,
    derived_diagnosis::{
        DerivedAttributionStatus as Status, DerivedObjectKind, DerivedParticipantRole as Role, DerivedSessionState,
        DerivedTransactionStart, DerivedUnseen, DerivedWaitBasis,
    },
    error_detail::DeliveryProblem,
    identity::{NativeActivityIdentity, SharedResourceKind},
    locate_error,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    valid_digest,
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use ts_rs::TS;

mod end_counts;
mod holding;
mod limits;
mod parts;
mod redaction;
mod relations;
mod resources;
mod statements;
#[cfg(test)]
mod tests;

pub use end_counts::DerivedEndCount;
pub use holding::{DerivedHolding, DerivedSmallHolders, HeldAmount, HeldUnit};
pub use limits::{
    MAX_END_COUNTS, MAX_NARROWED_STATEMENTS, MAX_PARTICIPANT_BYTES, MAX_PARTICIPANTS, MAX_SHARED_WAITS, MAX_WAIT_EDGES,
    has_room_for_text,
};
pub use parts::{DerivedPartProof, ResponsiblePart};
pub use relations::{DerivedRelation, DerivedRolesAt, DerivedWhen, ShownFor};
pub use resources::DerivedWaitResource;
pub use statements::{
    DerivedEarlierText, DerivedHistoryMatch, DerivedHistoryPlan, DerivedInnerLock, DerivedNarrowing,
    DerivedParticipantStatement, DerivedReason, DerivedStatement, DerivedStatementIdentity, DerivedStatementProof,
    DerivedStatementSupport, DerivedUnproven, DerivedUnprovenAt, ResponsibleStatement, forget_rows,
};

/// The description of a resource can have thousands of characters.
const MAX_TEXT_BYTES: usize = 16 * 1024;

fn bounded(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TEXT_BYTES
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedParticipants {
    pub entries: Vec<DerivedParticipant>,
    pub edges: Vec<DerivedWaitEdge>,
    pub shared_waits: Vec<DerivedSharedWait>,
    /// What is responsible without being a statement or a session.
    pub parts: Vec<ResponsiblePart>,
    /// At least this many more took part, waited for each other or were waited for, and aren't listed.
    pub omitted_entries: u32,
    pub omitted_edges: u32,
    pub omitted_shared_waits: u32,
    /// The latest look at those who had only little of what ran short. Some of them can be listed too.
    pub small_holders: Option<DerivedSmallHolders>,
    /// How many were the end of a wait at one look, where not all of them are listed.
    pub counted_ends: Vec<DerivedEndCount>,
    /// At one look the server could show only a part of those who waited, so there were more than anybody counted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub misses_waiters: bool,
    /// Those who are listed were seen more often than it says here. The first and the last look at whatever was seen of them
    /// stay.
    pub omits_looks: bool,
    /// Some texts were too long for the case and have only their beginning here. The rows that are linked beside them have
    /// more.
    pub shortens_texts: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedParticipant {
    /// Short, and unique within the case: "61", or "61/0" for a second request of the same session.
    id: String,
    /// `None` for a statement that only the query history knows.
    pub actor: Option<DerivedActor>,
    /// What it did at each time. The same session can be the head at one look and wait for somebody at the next.
    pub roles: Vec<DerivedRolesAt>,
    /// What each reading saw of it. Empty if others only named it.
    pub sightings: Vec<DerivedSighting>,
    /// Why no reading shows it. `None` once one does.
    pub unseen: Option<DerivedUnseen>,
    pub statements: Vec<DerivedParticipantStatement>,
    /// For an object that others waited for, the few statements that can have taken its lock.
    pub narrowed: Vec<DerivedNarrowing>,
    /// Why none of its statements could be proven, if somebody tried. Each reason belongs to the times for which it was
    /// tried.
    pub unproven: Vec<DerivedUnprovenAt>,
    pub client: Option<ActivityClient>,
    pub client_library: Option<ClientName>,
    pub client_process_id: Option<String>,
    /// The rows of others that name it, such as the row of a session that waited for it. In a judged case they stand only
    /// with that session or its wait, if it is listed.
    pub evidence: Vec<DiagnosticEvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedActor {
    Activity(ActivityKey),
    /// A session of a server that several databases share, read there and not in the case's database.
    Shared {
        member_id: String,
        member_kind: SharedResourceKind,
        key: ActivityKey,
    },
    /// Only a waiting session named it.
    WaitOwner(ActivityWaitOwner),
}

/// One participant at one moment.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedSighting {
    pub observed_at: String,
    /// Whether it waited for another session. `None` if the reading was partial or couldn't tell.
    pub waited: Option<bool>,
    pub state: Option<DerivedSessionState>,
    /// The state in the server's own word.
    pub native_state: Option<String>,
    pub command: Option<String>,
    pub database: Option<String>,
    /// How long its request had run.
    pub elapsed_ms: Option<Counter>,
    /// How long ago the request before the current one had started, or the last one of a session that runs nothing.
    pub last_request_started_ms: Option<Counter>,
    /// How long ago its last request had ended. For a session that runs nothing, that is how long it has been idle.
    pub last_request_ended_ms: Option<Counter>,
    pub logged_in_ms: Option<Counter>,
    /// The memory that the server had set aside for its statement. How much of it the statement used isn't in here.
    pub reserved_memory_bytes: Option<Counter>,
    /// The part that it had of what ran short. `None` if nothing says that it had any.
    pub held: Option<DerivedHolding>,
    /// What it waited for, with or without somebody who held it.
    pub wait: Option<DerivedSightingWait>,
    /// How many waited for it, if the server counted them. Not each of them has to be a participant.
    pub waiters: Option<CountedWaiters>,
    pub transaction: Option<DerivedTransaction>,
    pub evidence: DiagnosticEvidenceRef,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedSightingWait {
    pub wait_type: Option<String>,
    /// Empty if the server didn't say what it was.
    pub resources: Vec<ObservedWaitResource>,
    pub elapsed_ms: Option<Counter>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedTransaction {
    pub id: Option<String>,
    pub began: Option<DerivedTransactionStart>,
    pub open_count: Option<u32>,
    pub age_ms: Option<Counter>,
    /// What it had written to the log, if the server says it.
    pub log_bytes: Option<Counter>,
}

/// One participant waited for another at one moment.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedWaitEdge {
    /// The ID of a participant.
    pub waiter: String,
    pub blocker: DerivedWaitBlocker,
    pub observed_at: String,
    pub wait_type: Option<String>,
    pub mode: Option<String>,
    /// Only a reading of the locks knows it. It is never concluded from the mode that was asked for.
    pub held_mode: Option<String>,
    pub resource: Option<DerivedWaitResource>,
    /// The table, and the index if the lock is on one.
    pub object: Option<String>,
    pub index: Option<String>,
    pub object_kind: Option<DerivedObjectKind>,
    /// Whether the blocker changed the object itself, such as its definition. Only a reading of the locks knows it.
    pub being_changed: Option<bool>,
    pub elapsed_ms: Option<Counter>,
    pub basis: DerivedWaitBasis,
    /// The rows that show it, without the one that shows its waiter at this moment.
    pub evidence: Vec<DiagnosticEvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedWaitBlocker {
    Participant {
        id: String,
    },
    /// The server says that it doesn't know who holds it.
    Unknown {
        native_id: String,
        reason: UnknownWaitOwner,
    },
}

/// Many sessions that waited for one thing at one moment. The numbers count all of them, listed here or not.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedSharedWait {
    pub observed_at: String,
    pub waited_for: Contended,
    /// What the resource is, if the server said it.
    pub object: Option<String>,
    /// When the object had this resource. Another one can have it at another time.
    pub object_seen_at: Option<String>,
    pub object_kind: Option<DerivedObjectKind>,
    /// Whether one of those who held it changed the object itself, such as its definition.
    pub being_changed: Option<bool>,
    pub by_type: Vec<DerivedWaitCount>,
    pub longest_ms: Option<Counter>,
    pub evidence: Vec<DiagnosticEvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedWaitCount {
    pub wait_type: String,
    pub waiters: u32,
}

impl DerivedActor {
    /// `None` without the generation of the session, because its number alone can be used again.
    pub fn session(&self) -> Option<NativeActivityIdentity> {
        match self {
            Self::Activity(key) | Self::Shared { key, .. } => Some(key.session.clone()),
            Self::WaitOwner(owner) => owner.session(),
        }
    }

    pub fn request(&self) -> Option<&NativeActivityIdentity> {
        self.key().and_then(|key| key.request.as_ref())
    }

    pub fn key(&self) -> Option<&ActivityKey> {
        match self {
            Self::Activity(key) | Self::Shared { key, .. } => Some(key),
            Self::WaitOwner(_) => None,
        }
    }

    /// Whether it names one session or transaction, and not only a number that can be used again.
    pub fn is_identified(&self) -> bool {
        match self {
            Self::Activity(_) | Self::Shared { .. } => true,
            Self::WaitOwner(owner) => owner.has_causal_identity(),
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Activity(key) => key.is_valid(),
            Self::Shared { member_id, member_kind, key } => {
                valid_digest(member_id)
                    && matches!(member_kind, SharedResourceKind::Instance | SharedResourceKind::Node)
                    && key.is_valid()
            }
            Self::WaitOwner(owner) => owner.is_valid() && owner.is_blocker(),
        }
    }

    fn label(&self) -> &str {
        match self {
            Self::Activity(key) | Self::Shared { key, .. } => &key.session.id,
            Self::WaitOwner(ActivityWaitOwner::Session { id, .. }) => id,
            Self::WaitOwner(
                ActivityWaitOwner::Transaction { native_id, .. } | ActivityWaitOwner::Unknown { native_id, .. },
            ) => native_id,
        }
    }
}

impl DerivedParticipant {
    /// The case gives it its ID when it is added.
    pub fn new(actor: Option<DerivedActor>, when: DerivedWhen, roles: impl IntoIterator<Item = Role>) -> Self {
        Self {
            id: String::new(),
            actor,
            roles: vec![DerivedRolesAt { when, roles: roles.into_iter().collect() }],
            sightings: Vec::new(),
            unseen: None,
            statements: Vec::new(),
            narrowed: Vec::new(),
            unproven: Vec::new(),
            client: None,
            client_library: None,
            client_process_id: None,
            evidence: Vec::new(),
        }
    }

    /// A session as its own row shows it. `waited` is `None` if the reading was partial. Only an affected session's
    /// statement is the one that waited. For every other it is what the session ran then, which proves nothing.
    pub fn from_activity<N: NativeSessionDetails, L>(
        row: &RequestPoint<N, L>,
        roles: impl IntoIterator<Item = Role>,
        observed_at: &str,
        waited: Option<bool>,
        evidence: DiagnosticEvidenceRef,
    ) -> Self {
        let when = DerivedWhen::look(observed_at);
        let mut participant = Self::new(Some(DerivedActor::Activity(row.key.clone())), when, roles);
        let ran = row.query_hash.is_some() || row.code.is_some() || row.statement.is_available();
        if row.key.request.is_some() || ran || row.previous.is_some() {
            let statement = DerivedStatement::from_activity(row, observed_at);
            participant.statements.push(if row.previous.is_some() {
                DerivedParticipantStatement::Previous { statement }
            } else if participant.is(Role::Affected) {
                DerivedParticipantStatement::Suffered { statement }
            } else if row.idle {
                DerivedParticipantStatement::Previous { statement }
            } else {
                DerivedParticipantStatement::Current { statement }
            });
        }
        participant.sightings.push(DerivedSighting {
            observed_at: observed_at.into(),
            waited,
            state: Some(match (row.idle, row.open_transactions) {
                (true, Some(1..)) => DerivedSessionState::IdleInTransaction,
                (true, _) => DerivedSessionState::Idle,
                (false, _) if row.request_wait().is_some() => DerivedSessionState::Waiting,
                (false, _) => DerivedSessionState::Running,
            }),
            native_state: text(Some(&row.state)),
            command: text(row.command.as_ref()),
            database: text(row.database.as_ref()),
            elapsed_ms: row.elapsed_ms,
            last_request_started_ms: row.last_request_age_ms,
            last_request_ended_ms: row.session_context.as_ref().and_then(|session| session.last_request_end_age_ms),
            logged_in_ms: row.session_context.as_ref().and_then(|session| session.login_age_ms),
            reserved_memory_bytes: row.session_context.reserved_memory(),
            held: None,
            wait: row.request_wait().map(|wait| DerivedSightingWait {
                wait_type: text(wait.native_type.as_ref()),
                resources: wait.identified_resources.clone(),
                elapsed_ms: wait.elapsed_ms,
            }),
            waiters: row.session_context.counted_waiters(),
            transaction: (row.open_transactions.is_some() || row.transaction_age_ms.is_some()).then(|| {
                DerivedTransaction {
                    open_count: row.open_transactions,
                    age_ms: row.transaction_age_ms,
                    log_bytes: row.session_context.transaction_log().map(|log| log.bytes),
                    ..DerivedTransaction::default()
                }
            }),
            evidence,
        });
        participant.client.clone_from(&row.client);
        if let Some(session) = &row.session_context {
            participant.client_library.clone_from(&session.client_library);
            participant.client_process_id = text(session.client_process_id.as_ref());
        }
        participant.hide_secrets();
        participant
    }

    /// Whether it's certain which session or transaction it is. A number can be used again later, but not within one look. So
    /// it's enough on the screen and in a saved scan, where one look is all there is, if that look showed the session.
    pub fn is_identified(&self) -> bool {
        let Some(actor) = &self.actor else { return false };
        actor.is_identified()
            || matches!(actor, DerivedActor::WaitOwner(ActivityWaitOwner::Session { .. }))
                && self.sightings.first().is_some_and(|first| {
                    let mut rows = self.sightings.iter().map(|seen| &seen.evidence).chain(&self.evidence);
                    first.evidence.origin != EvidenceOrigin::Capture
                        && rows.all(|row| row.is_of_the_read_of(&first.evidence))
                })
    }

    /// What an event, a measurement or the query history tells of a statement that failed, waited or was slow. None of them
    /// names a session.
    pub fn without_session(
        statement: DerivedStatement,
        when: DerivedWhen,
        client: Option<ActivityClient>,
        evidence: DiagnosticEvidenceRef,
    ) -> Self {
        let mut participant = Self::new(None, when, [Role::Affected]).reported_by(client, evidence);
        participant.statements.push(DerivedParticipantStatement::Suffered { statement });
        participant
    }

    /// A statement whose own work is what its measurement shows.
    pub fn did_the_work(statement: DerivedStatement, when: DerivedWhen, row: DiagnosticEvidenceRef) -> Result<Self> {
        let identity =
            statement.identity.clone().ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))?;
        let (relations, proof) = (vec![DerivedRelation::at(when.clone())], DerivedStatementProof::MeasuredWork);
        let statement = ResponsibleStatement::new(identity, statement, relations, proof, vec![row.clone()])?;
        let mut participant = Self::new(None, when, [Role::Contributor]).reported_by(None, row);
        participant.statements.push(DerivedParticipantStatement::Responsible { statement });
        Ok(participant)
    }

    /// The client that a row names, without the passwords that it can have in its name.
    pub fn reported_by(mut self, client: Option<ActivityClient>, evidence: DiagnosticEvidenceRef) -> Self {
        self.client = client;
        self.evidence.push(evidence);
        self.hide_secrets();
        self
    }

    /// A session that the row of an incident names. `text` is what the capture has of its statement.
    pub fn of_a_row(
        named: NamedSession,
        observed_at: &str,
        row: DiagnosticEvidenceRef,
        text: Option<DefinitionPayload>,
    ) -> Result<Self> {
        let NamedSession { role, session } = named;
        let SeenSession { actor, client, state, native_state, database, transaction_age_ms, statement } = session;
        let when = DerivedWhen::look(observed_at);
        let mut participant = Self::new(Some(actor), when, [role]).reported_by(client, row.clone());
        participant.sightings.push(DerivedSighting {
            state,
            native_state,
            database,
            transaction: transaction_age_ms
                .map(|age| DerivedTransaction { age_ms: Some(age), ..DerivedTransaction::default() }),
            ..DerivedSighting::new(observed_at, None, row.clone())
        });
        let Some(SeenStatement { identity, ran, row: _ }) = statement else { return Ok(participant) };
        let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        let statement = DerivedStatement {
            identity: Some(DerivedStatementIdentity::Native(identity)),
            observed_at: Some(observed_at.into()),
            ..DerivedStatement::new(text.unwrap_or(unread))
        };
        participant.statements.push(match ran {
            WhenItRan::Before => DerivedParticipantStatement::Previous { statement },
            WhenItRan::Then | WhenItRan::WholeTransaction => DerivedParticipantStatement::Current { statement },
        });
        if ran != WhenItRan::WholeTransaction {
            return Ok(participant);
        }
        let own = participant.own_look();
        participant.responsible(&own, &DerivedStatementProof::WholeTransaction, &[row])
    }

    /// Gives a reason why the statement that it ran at that moment may be responsible, seen with the same look. What waited,
    /// or ran before, keeps the meaning it has.
    pub fn supported(self, support: &DerivedStatementSupport) -> Self {
        let own = self.own_look();
        self.supported_in(own, support)
    }

    /// The same for a reason that another look showed. It says what it saw, so that it counts only where that is the same.
    pub fn supported_in(mut self, relation: DerivedRelation, support: &DerivedStatementSupport) -> Self {
        // Without a time it would count for none.
        if relation.when == DerivedWhen::Unknown {
            return self;
        }
        let reason = DerivedReason { why: support.clone(), relations: vec![relation] };
        for known in &mut self.statements {
            match known {
                DerivedParticipantStatement::Current { statement } if statement.is_known() => {
                    let (statement, support) = (statement.clone(), vec![reason.clone()]);
                    *known = DerivedParticipantStatement::Supported { statement, support };
                }
                DerivedParticipantStatement::Supported { support, .. } if !support.contains(&reason) => {
                    support.push(reason.clone());
                }
                _ => {}
            }
        }
        self
    }

    /// Gives a reason why the last request of this idle session may be responsible, seen with that relation.
    pub fn supported_by_its_last_request(mut self, relation: DerivedRelation, why: &DerivedStatementSupport) -> Self {
        for known in &mut self.statements {
            if let DerivedParticipantStatement::Previous { statement } = known
                && statement.is_known()
            {
                let support = vec![DerivedReason { why: why.clone(), relations: vec![relation.clone()] }];
                *known = DerivedParticipantStatement::Supported { statement: statement.clone(), support };
            }
        }
        self
    }

    /// The statement that it ran at that moment is responsible for the wait that the relation names. If the server has no
    /// name of its own for the statement, nobody can tell it from the next one, and it stays what it was.
    pub fn responsible(
        mut self,
        relation: &DerivedRelation,
        proof: &DerivedStatementProof,
        evidence: &[DiagnosticEvidenceRef],
    ) -> Result<Self> {
        if relation.when == DerivedWhen::Unknown {
            return Ok(self);
        }
        for known in &mut self.statements {
            if let DerivedParticipantStatement::Current { statement } = known
                && let Some(identity) = statement.identity.clone()
            {
                let statement = ResponsibleStatement::new(
                    identity,
                    statement.clone(),
                    vec![relation.clone()],
                    proof.clone(),
                    evidence.to_vec(),
                )?;
                *known = DerivedParticipantStatement::Responsible { statement };
            }
        }
        Ok(self)
    }

    /// Somebody tried to prove at its own look what it ran, and couldn't.
    pub fn unproven_because(mut self, reason: DerivedUnproven) -> Self {
        let when = vec![self.own_look().when];
        self.unproven.push(DerivedUnprovenAt { reason, when });
        self
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// At any time. What it was at one time is in `roles`.
    pub fn is(&self, role: Role) -> bool {
        self.roles.iter().any(|at| at.roles.contains(&role))
    }

    /// At any time, something happened to it.
    pub fn is_victim(&self) -> bool {
        self.all_roles().into_iter().any(Role::is_victim)
    }

    pub fn all_roles(&self) -> BTreeSet<Role> {
        self.roles.iter().flat_map(|at| &at.roles).copied().collect()
    }

    pub fn receipts(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.sightings
            .iter()
            .map(|sighting| &sighting.evidence)
            .chain(&self.evidence)
            .chain(self.statements.iter().flat_map(DerivedParticipantStatement::evidence))
            .chain(self.narrowed.iter().flat_map(DerivedNarrowing::receipts))
    }

    /// A later look at the same statement of the same request can have the text that the first one was missing.
    pub fn add_missing_text(&mut self, statement: &DefinitionPayload) {
        if let Some(text) = self.texts_mut().find(|text| !text.is_available()) {
            text.clone_from(statement);
        }
    }

    /// Every text of a statement or a batch, as far as they were read.
    pub fn texts_mut(&mut self) -> impl Iterator<Item = &mut DefinitionPayload> {
        let narrowed = self.narrowed.iter_mut().flat_map(|narrowing| &mut narrowing.statements);
        self.statements
            .iter_mut()
            .flat_map(DerivedParticipantStatement::texts_mut)
            .chain(narrowed.flat_map(DerivedStatement::texts_mut))
    }

    fn known_statements(&self) -> impl Iterator<Item = &DerivedStatement> {
        let narrowed = self.narrowed.iter().flat_map(|narrowing| &narrowing.statements);
        self.statements.iter().map(DerivedParticipantStatement::statement).chain(narrowed)
    }

    fn relations(&self) -> impl Iterator<Item = &DerivedRelation> {
        let narrowed = self.narrowed.iter().flat_map(|narrowing| &narrowing.relations);
        self.statements.iter().flat_map(DerivedParticipantStatement::relations).chain(narrowed)
    }

    fn rests_on(&self, capture: &CaptureIdentity) -> bool {
        let said = self.relations().filter_map(|relation| relation.said_in.as_ref());
        let texts = self.known_statements().filter_map(|statement| Some(&statement.text_from.as_ref()?.capture));
        self.receipts().any(|row| row.capture == *capture) || said.chain(texts).any(|read| read.capture == *capture)
    }

    /// Others waited for it, and no reading says what it did. So nothing shows that the chain ended with it, unless it's a
    /// transaction in which nothing runs.
    fn is_only_named(&self) -> bool {
        let Some(DerivedActor::WaitOwner(owner)) = &self.actor else { return false };
        self.sightings.is_empty()
            && !matches!(owner, ActivityWaitOwner::Unknown { .. })
            && (owner.has_no_session() || !self.is(Role::HeadBlocker))
    }

    /// Whether the row can be one of this session and this request. Only a row of the activity names them.
    fn is_in(&self, row: &DiagnosticEvidenceRef) -> bool {
        let NativeRecordIdentity::Activity(key) = &row.native_key else { return true };
        self.actor.as_ref().is_some_and(|actor| {
            actor.session().as_ref() == Some(&key.session)
                && actor.request().zip(key.request.as_ref()).is_none_or(|(own, seen)| own == seen)
        })
    }

    /// What a dispute names has to stand there as well.
    fn has_rivals_of(&self, known: &DerivedParticipantStatement) -> bool {
        let DerivedParticipantStatement::Disputed { against, .. } = known else { return true };
        let is_there = |rival: &DerivedStatementIdentity| {
            self.statements.iter().any(|other| other.statement().identity.as_ref() == Some(rival))
        };
        against.iter().all(is_there)
    }

    fn hide_secrets(&mut self) {
        if let Some(client) = &mut self.client {
            client.hide_secrets();
        }
        if let Some(library) = &mut self.client_library {
            library.hide_secrets();
        }
    }

    fn is_valid(&self) -> bool {
        !self.roles.is_empty()
            && self.roles.iter().all(DerivedRolesAt::is_valid)
            && self
                .roles
                .iter()
                .enumerate()
                .all(|(at, one)| self.roles[..at].iter().all(|other| !other.when.is_same(&one.when)))
            && self.actor.as_ref().is_none_or(DerivedActor::is_valid)
            && self.sightings.iter().all(|seen| seen.is_valid() && self.is_in(&seen.evidence))
            && (self.unseen.is_none() || self.is_only_named())
            && self.says_how_much_it_held()
            && self.statements.iter().all(|known| known.is_valid() && self.has_rivals_of(known))
            && self.narrowed.iter().all(DerivedNarrowing::is_valid)
            && self.unproven.iter().all(DerivedUnprovenAt::is_valid)
            && self.client.as_ref().is_none_or(ActivityClient::is_valid)
            && self.client_library.as_ref().is_none_or(ClientName::fits)
            && self.client_process_id.as_deref().is_none_or(bounded)
            && valid_receipts(&self.evidence)
            && self.receipts().next().is_some()
    }
}

impl DerivedSighting {
    /// Nothing else is known about that moment.
    pub fn new(observed_at: &str, waited: Option<bool>, evidence: DiagnosticEvidenceRef) -> Self {
        Self {
            observed_at: observed_at.into(),
            waited,
            state: None,
            native_state: None,
            command: None,
            database: None,
            elapsed_ms: None,
            last_request_started_ms: None,
            last_request_ended_ms: None,
            logged_in_ms: None,
            reserved_memory_bytes: None,
            held: None,
            wait: None,
            waiters: None,
            transaction: None,
            evidence,
        }
    }

    fn is_valid(&self) -> bool {
        utc(&self.observed_at)
            && [&self.native_state, &self.command, &self.database].into_iter().flatten().all(|value| bounded(value))
            && self.wait.as_ref().is_none_or(|wait| {
                wait.wait_type.as_deref().is_none_or(bounded)
                    && wait.resources.iter().all(ObservedWaitResource::is_valid)
            })
            && self.held.as_ref().is_none_or(DerivedHolding::is_valid)
            && self.transaction.as_ref().is_none_or(|transaction| transaction.id.as_deref().is_none_or(bounded))
            && self.evidence.is_valid()
    }
}

impl DerivedWaitEdge {
    fn is_valid(&self) -> bool {
        utc(&self.observed_at)
            && [&self.wait_type, &self.mode, &self.held_mode, &self.object, &self.index]
                .into_iter()
                .flatten()
                .all(|value| bounded(value))
            && self.resource.as_ref().is_none_or(DerivedWaitResource::is_valid)
            && valid_receipts(&self.evidence)
    }

    /// `None` if the server doesn't know who it is.
    pub fn blocker_id(&self) -> Option<&str> {
        match &self.blocker {
            DerivedWaitBlocker::Participant { id } => Some(id),
            DerivedWaitBlocker::Unknown { .. } => None,
        }
    }
}

impl DerivedSharedWait {
    fn is_valid(&self) -> bool {
        utc(&self.observed_at)
            && self.waited_for.is_valid()
            && self.object.as_deref().is_none_or(bounded)
            && self.object_seen_at.as_deref().is_none_or(utc)
            && !self.by_type.is_empty()
            && self.by_type.iter().all(|count| bounded(&count.wait_type) && count.waiters > 0)
            && statements::cited(&self.evidence)
    }
}

impl DerivedParticipants {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn get(&self, id: &str) -> Option<&DerivedParticipant> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Adds a participant under an ID of its own, which the edges use.
    pub fn add(&mut self, mut participant: DerivedParticipant) -> Result<String> {
        if !participant.is_valid() {
            return Err(invalid());
        }
        participant.id = self.free_id(&participant);
        let id = participant.id.clone();
        self.entries.push(participant);
        Ok(id)
    }

    fn free_id(&self, participant: &DerivedParticipant) -> String {
        let identity = participant.statements.first().and_then(|statement| statement.statement().identity.as_ref());
        let label = match (&participant.actor, identity) {
            (Some(actor), _) => actor.label(),
            (None, Some(identity)) => identity.label(),
            (None, None) => "statement",
        };
        let request = participant.actor.as_ref().and_then(DerivedActor::request).map(|request| request.id.as_str());
        std::iter::once(label.to_owned())
            .chain(request.map(|request| format!("{label}/{request}")))
            .chain((2..).map(|number| format!("{label}#{number}")))
            .find(|id| self.get(id).is_none())
            .unwrap_or_default()
    }

    /// Both ends have to be participants, unless the server says that it doesn't know the blocker.
    pub fn connect(&mut self, edge: DerivedWaitEdge) -> Result<()> {
        if !edge.is_valid() || !self.has_ends_of(&edge) || !self.shows(&edge) {
            return Err(invalid());
        }
        self.edges.push(edge);
        Ok(())
    }

    pub fn share(&mut self, wait: DerivedSharedWait) -> Result<()> {
        if !wait.is_valid() {
            return Err(invalid());
        }
        self.shared_waits.push(wait);
        Ok(())
    }

    /// Something other than a statement or a session is responsible.
    pub fn blame(&mut self, part: ResponsiblePart) -> Result<()> {
        if !self.has_worker_of(&part) {
            return Err(invalid());
        }
        self.parts.push(part);
        Ok(())
    }

    /// Whether anything here can carry this status. How much is really known is decided where the case is judged. A
    /// stored row can come from anywhere, so it is refused if it claims more than it holds, or if it holds a proof of
    /// another time.
    pub fn allows(&self, status: Status) -> bool {
        type Known = DerivedParticipantStatement;
        // Nobody in a ring is the one to blame, whatever is known of its statements.
        let in_ring = |entry: &DerivedParticipant, at: &DerivedRolesAt| self.waits_in_ring(entry.id(), &at.when);
        let had_part_of = |entry: &DerivedParticipant, at: &DerivedRolesAt| {
            at.roles.iter().any(|role| role.had_part()) && !in_ring(entry, at)
        };
        match status {
            Status::Unestablished => true,
            Status::ActorOnly => self
                .entries
                .iter()
                .any(|entry| entry.is_identified() && entry.roles.iter().any(|at| had_part_of(entry, at))),
            Status::Ring => self.entries.iter().any(|entry| entry.roles.iter().any(|at| in_ring(entry, at))),
            Status::CandidatesOnly => {
                self.parts.iter().any(ResponsiblePart::is_only_likely)
                    || self.entries.iter().any(|entry| {
                        let had_part = |at: &DerivedRolesAt| had_part_of(entry, at);
                        entry.statements.iter().any(|known| match known {
                            Known::Supported { support, .. } => support.iter().any(|reason| {
                                self.counts_in(entry, &reason.relations, reason.why.shown_for(), had_part)
                            }),
                            Known::Responsible { statement } | Known::Disputed { statement, .. } => {
                                self.counts_in(entry, statement.relations(), statement.proof().shown_for(), had_part)
                            }
                            Known::Suffered { .. }
                            | Known::Current { .. }
                            | Known::Previous { .. }
                            | Known::InRing { .. }
                            | Known::InLine { .. } => false,
                        })
                    })
            }
            Status::Narrowed => self.entries.iter().any(|entry| {
                let had_part = |at: &DerivedRolesAt| had_part_of(entry, at);
                entry.narrowed.iter().any(|few| self.counts_in(entry, &few.relations, few.shown_for(), had_part))
            }),
            Status::PartConfirmed => self.parts.iter().any(|part| match part.proof() {
                DerivedPartProof::RanAsParticipant { participant, when } => {
                    let worked = |at: &DerivedRolesAt| when.iter().any(|when| when.is_same(&at.when));
                    self.get(participant)
                        .is_some_and(|worker| worker.roles.iter().any(|at| worked(at) && had_part_of(worker, at)))
                }
                DerivedPartProof::EngineReported
                | DerivedPartProof::ReachedLimit
                | DerivedPartProof::FoundByCheck
                | DerivedPartProof::Listed { .. } => true,
                DerivedPartProof::Likely => false,
            }),
            Status::StatementConfirmed => self.entries.iter().any(|entry| {
                let ends = |at: &DerivedRolesAt| {
                    [Role::HeadBlocker, Role::Holder, Role::Retainer, Role::Contributor]
                        .iter()
                        .any(|role| at.roles.contains(role))
                };
                entry.statements.iter().any(|known| {
                    matches!(known, Known::Responsible { statement }
                        if self.counts_in(entry, statement.relations(), statement.proof().shown_for(), ends))
                })
            }),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.within_limits()
            && self.entries.iter().map(|entry| entry.id.as_str()).collect::<HashSet<_>>().len() == self.entries.len()
            && self.entries.iter().all(|entry| bounded(&entry.id) && entry.is_valid())
            && self.edges.iter().all(|edge| edge.is_valid() && self.has_ends_of(edge) && self.shows(edge))
            && self.shared_waits.iter().all(DerivedSharedWait::is_valid)
            && self.small_holders.as_ref().is_none_or(DerivedSmallHolders::is_valid)
            && self.counted_ends.iter().all(|counted| self.lists_a_part_of(counted))
            && self.parts.iter().all(|part| self.has_worker_of(part))
    }

    fn has_ends_of(&self, edge: &DerivedWaitEdge) -> bool {
        self.get(&edge.waiter).is_some()
            && match &edge.blocker {
                DerivedWaitBlocker::Participant { id } => *id != edge.waiter && self.get(id).is_some(),
                DerivedWaitBlocker::Unknown { native_id, .. } => bounded(native_id),
            }
    }

    fn shows(&self, edge: &DerivedWaitEdge) -> bool {
        !edge.evidence.is_empty() || self.waiter_rows(edge).next().is_some()
    }

    /// The rows that show the waiter at the moment of this wait.
    pub fn waiter_rows(&self, edge: &DerivedWaitEdge) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let seen = self.get(&edge.waiter).into_iter().flat_map(|waiter| &waiter.sightings);
        seen.filter(move |seen| seen.observed_at == edge.observed_at).map(|seen| &seen.evidence)
    }

    fn has_worker_of(&self, part: &ResponsiblePart) -> bool {
        part.worker().is_none_or(|id| self.get(id).is_some())
    }

    pub fn evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.entries
            .iter()
            .flat_map(DerivedParticipant::receipts)
            .chain(self.edges.iter().flat_map(|edge| &edge.evidence))
            .chain(self.shared_waits.iter().flat_map(|wait| &wait.evidence))
            .chain(self.parts.iter().flat_map(ResponsiblePart::evidence))
    }

    /// Without anybody who was seen in this capture or is named because of it, and without the waits of those who go. How many
    /// had only little names no capture, so nobody knows that any more either.
    #[must_use]
    pub fn without_capture(mut self, capture: &CaptureIdentity) -> Self {
        let is_it = |row: &DiagnosticEvidenceRef| row.capture == *capture;
        self.entries.retain(|entry| !entry.rests_on(capture));
        self.edges.retain(|edge| !edge.evidence.iter().any(is_it));
        self.shared_waits.retain(|wait| !wait.evidence.iter().any(is_it));
        self.parts.retain(|part| !part.evidence().iter().any(is_it));
        let edges = std::mem::take(&mut self.edges);
        self.edges = edges.into_iter().filter(|edge| self.has_ends_of(edge) && self.shows(edge)).collect();
        let parts = std::mem::take(&mut self.parts);
        self.parts = parts.into_iter().filter(|part| self.has_worker_of(part)).collect();
        (self.omitted_entries, self.omitted_edges, self.omitted_shared_waits) = (0, 0, 0);
        self.small_holders = None;
        self
    }

    /// The reads that have something which no row of the evidence shows: a text from before this case, or what a server said
    /// about a lock.
    pub fn answered_in(&self) -> impl Iterator<Item = &DiagnosticCaptureRef> {
        let texts = self.entries.iter().flat_map(DerivedParticipant::known_statements);
        let texts = texts.filter_map(|statement| Some(&statement.text_from.as_ref()?.capture));
        let said = self.entries.iter().flat_map(DerivedParticipant::relations);
        texts.chain(said.filter_map(|relation| relation.said_in.as_ref()))
    }

    /// The captures in which a statement was looked for and not found.
    pub fn searched(&self) -> impl Iterator<Item = &DiagnosticCaptureRef> {
        self.entries.iter().flat_map(DerivedParticipant::known_statements).flat_map(|statement| {
            match &statement.history {
                Some(DerivedHistoryMatch::NoMatch { captures }) => captures.as_slice(),
                _ => &[],
            }
        })
    }

    pub fn hide_secrets(&mut self) {
        self.entries.iter_mut().for_each(DerivedParticipant::hide_secrets);
    }
}

/// A name or a state. An empty one says nothing, and one that is too long stays in its row.
pub fn text(value: Option<&String>) -> Option<String> {
    value.filter(|value| bounded(value)).cloned()
}

fn invalid() -> culprit_model::Error {
    locate_error!(DeliveryProblem::InvalidContract.error())
}
