//! What is known of a participant's statement. Its kind says what the text may be used for: the current SQL of a
//! session that blocks is context, and only a proof of its own makes a statement responsible.
use super::{
    DerivedRelation, DerivedWhen, MAX_NARROWED_STATEMENTS, ShownFor, bounded, redaction::keep_name,
    resources::close_words,
};
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef,
    activity::{ActivitySession, CodeContent, NativeSessionDetails, PreviousRequest, RequestCode, RequestPoint},
    derived_diagnosis::validation::{has_its_definition, is_measured, valid_receipts},
};
use culprit_model::{
    Counter, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, Result,
    derived_diagnosis::{DerivedLockBasis, DerivedPlanLink},
    dialect::grammar::GrammarProfile,
    error::SourceRefusal,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
    plan::{DefinitionPayload, sanitize_deadlock_identifier},
    redact::{REDACTED_PLACEHOLDER, public},
    workload::{
        family::{StatementFamily, StatementId},
        share::StorageUse,
    },
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedParticipantStatement {
    /// The statement that waited or failed.
    Suffered {
        statement: DerivedStatement,
    },
    /// What the session ran when it was read. It says nothing about what it ran before.
    Current {
        statement: DerivedStatement,
    },
    /// The last statement of a session that ran nothing when it was read.
    Previous {
        statement: DerivedStatement,
    },
    /// It took part in a ring, such as a deadlock: its session waited with it for something that another one had, while others
    /// waited for what its session had. Nobody in a ring is the one to blame, whoever the server ended.
    InRing {
        statement: DerivedStatement,
        /// The rings. It counts for nothing else.
        relations: Vec<DerivedRelation>,
    },
    /// Its own request waited, and others stood in line behind that request. It made them wait, and it isn't to blame: that
    /// is whoever stood in front of it.
    InLine {
        statement: DerivedStatement,
        /// When they stood there. It counts for nothing else.
        relations: Vec<DerivedRelation>,
    },
    /// It may be responsible, for the reasons given. None of them is a proof.
    Supported {
        statement: DerivedStatement,
        support: Vec<DerivedReason>,
    },
    /// A proof names it, and other proofs name the statements of `against` for the same wait. At most one can be right, and
    /// no later reading can tell which one: that wait is over.
    Disputed {
        statement: ResponsibleStatement,
        against: Vec<DerivedStatementIdentity>,
    },
    Responsible {
        statement: ResponsibleStatement,
    },
}

/// Why a statement may be responsible, and what that was seen with. It counts for nothing else.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedReason {
    pub why: DerivedStatementSupport,
    pub relations: Vec<DerivedRelation>,
}

impl DerivedParticipantStatement {
    pub fn statement(&self) -> &DerivedStatement {
        match self {
            Self::Suffered { statement }
            | Self::Current { statement }
            | Self::Previous { statement }
            | Self::InRing { statement, .. }
            | Self::InLine { statement, .. }
            | Self::Supported { statement, .. } => statement,
            Self::Disputed { statement, .. } | Self::Responsible { statement } => &statement.statement,
        }
    }

    /// What each reason or proof was seen with.
    pub fn relations(&self) -> impl Iterator<Item = &DerivedRelation> {
        let (reasons, proven): (&[DerivedReason], &[DerivedRelation]) = match self {
            Self::Suffered { .. } | Self::Current { .. } | Self::Previous { .. } => (&[], &[]),
            Self::InRing { relations, .. } | Self::InLine { relations, .. } => (&[], relations),
            Self::Supported { support, .. } => (support, &[]),
            Self::Disputed { statement, .. } | Self::Responsible { statement } => (&[], &statement.relations),
        };
        reasons.iter().flat_map(|reason| &reason.relations).chain(proven)
    }

    pub(super) fn redact(&mut self, grammar: &GrammarProfile) {
        match self {
            Self::Suffered { statement } | Self::Current { statement } | Self::Previous { statement } => {
                statement.redact(grammar);
            }
            Self::InRing { statement, relations } | Self::InLine { statement, relations } => {
                statement.redact(grammar);
                relations.iter_mut().for_each(DerivedRelation::redact);
            }
            Self::Supported { statement, support } => {
                statement.redact(grammar);
                for DerivedReason { why, relations } in support {
                    why.redact();
                    relations.iter_mut().for_each(DerivedRelation::redact);
                }
            }
            Self::Disputed { statement, against } => {
                statement.redact(grammar);
                public(against);
            }
            Self::Responsible { statement } => statement.redact(grammar),
        }
    }

    /// The statement and the batch around it, as far as they were read.
    pub fn texts_mut(&mut self) -> impl Iterator<Item = &mut DefinitionPayload> {
        self.statement_mut().texts_mut()
    }

    /// Its text is from a read before this case.
    pub fn text_came_from(&mut self, read: DerivedEarlierText) {
        self.statement_mut().text_from = Some(read);
    }

    /// It took the lock through something that it runs or uses.
    pub fn took_the_lock_inside(&mut self, inner: DerivedInnerLock) {
        self.statement_mut().inner_lock = Some(inner);
    }

    /// The history has the whole text of a statement whose own was cut or missing. Its match has the row of it.
    pub fn text_was_found(&mut self, text: DefinitionPayload) {
        let statement = self.statement_mut();
        (statement.sql, statement.text_from) = (text, None);
    }

    pub fn found_in_history(&mut self, found: DerivedHistoryMatch) {
        self.statement_mut().history = Some(found);
    }

    fn statement_mut(&mut self) -> &mut DerivedStatement {
        match self {
            Self::Suffered { statement }
            | Self::Current { statement }
            | Self::Previous { statement }
            | Self::InRing { statement, .. }
            | Self::InLine { statement, .. }
            | Self::Supported { statement, .. } => statement,
            Self::Disputed { statement, .. } | Self::Responsible { statement } => &mut statement.statement,
        }
    }

    pub fn evidence(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let support = match self {
            Self::Supported { support, .. } => support.as_slice(),
            _ => &[],
        };
        let proof = match self {
            Self::Disputed { statement, .. } | Self::Responsible { statement } => statement.evidence.as_slice(),
            _ => &[],
        };
        let seen = support.iter().filter_map(|reason| match &reason.why {
            DerivedStatementSupport::SeenOnObject { evidence, .. } => Some(evidence.as_slice()),
            _ => None,
        });
        let history = self.statement().history.as_ref().map_or(&[][..], DerivedHistoryMatch::evidence);
        proof.iter().chain(seen.flatten()).chain(history)
    }

    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Suffered { statement } | Self::Current { statement } | Self::Previous { statement } => {
                statement.is_valid()
            }
            Self::InRing { statement, relations } | Self::InLine { statement, relations } => {
                statement.is_valid() && are_named(relations)
            }
            Self::Supported { statement, support } => {
                statement.is_valid()
                    && !support.is_empty()
                    && support.iter().all(|reason| reason.why.is_valid() && are_named(&reason.relations))
            }
            Self::Disputed { statement, against } => {
                statement.is_valid()
                    && !against.is_empty()
                    && against
                        .iter()
                        .all(|other| other.is_valid() && Some(other) != statement.statement.identity.as_ref())
            }
            Self::Responsible { statement } => statement.is_valid(),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedStatement {
    pub identity: Option<DerivedStatementIdentity>,
    /// The batch or module it ran in. It never stands in for the identity of the statement, and the text of a whole
    /// batch is never shown as the statement's own.
    pub code: Option<RequestCode>,
    pub query_hash: Option<String>,
    /// What the query history calls it, if the server said so while it ran. It is found there with this name, and
    /// without one no match is exact.
    pub history_name: Option<NativeIdentity>,
    /// The object it worked on.
    pub object: Option<String>,
    pub sql: DefinitionPayload,
    /// When a session was seen with it. `None` for a statement that only the query history knows.
    pub observed_at: Option<String>,
    /// `None` until somebody could look for it in the query history.
    pub history: Option<DerivedHistoryMatch>,
    /// The read that has the text, if it was before this case. The server gave both statements the same name and the
    /// same hash. `None` if the text was read for this case, or if there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub text_from: Option<DerivedEarlierText>,
    /// Without it, the text would seem to contradict that the statement took the lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub inner_lock: Option<DerivedInnerLock>,
}

/// A statement took a lock through something that it runs or uses. What that was isn't known.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedInnerLock {
    /// It only calls something or runs a block.
    Call,
    /// Others waited for this object, and the text doesn't name it.
    Unnamed { object: String },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedEarlierText {
    pub read_at: String,
    pub capture: DiagnosticCaptureRef,
}

impl DerivedInnerLock {
    /// `None` if the object has no name that may be shown.
    fn redacted(self, grammar: &GrammarProfile) -> Option<Self> {
        match self {
            Self::Call => Some(Self::Call),
            Self::Unnamed { object } => {
                let mut name = Some(object);
                keep_name(&mut name, grammar);
                name.map(|object| Self::Unnamed { object })
            }
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Call => true,
            Self::Unnamed { object } => bounded(object),
        }
    }
}

impl DerivedStatement {
    pub fn new(sql: DefinitionPayload) -> Self {
        Self {
            identity: None,
            code: None,
            query_hash: None,
            history_name: None,
            object: None,
            sql,
            observed_at: None,
            history: None,
            text_from: None,
            inner_lock: None,
        }
    }

    pub(super) fn from_activity<N: NativeSessionDetails, L>(row: &RequestPoint<N, L>, observed_at: &str) -> Self {
        let (code, sql) = match &row.previous {
            Some(PreviousRequest::Statement { text }) => (None, text),
            Some(PreviousRequest::Code { code }) => (Some(code), &row.statement),
            None => (row.code.as_ref(), &row.statement),
        };
        Self {
            identity: row.statement_identity.clone().map(DerivedStatementIdentity::Native),
            code: code.cloned(),
            query_hash: row.query_hash.clone(),
            history_name: row.session_context.history_name(),
            observed_at: Some(observed_at.into()),
            ..Self::new(sql.clone())
        }
    }

    /// The server named the batch and none of its statements, and the batch can be read.
    pub fn is_only_a_batch(&self) -> bool {
        !self.sql.is_available() && self.batch().is_some_and(DefinitionPayload::is_available)
    }

    fn batch(&self) -> Option<&DefinitionPayload> {
        self.code.as_ref().and_then(RequestCode::batch)
    }

    /// Whoever shows it has to say if it's the text of a whole batch.
    pub(in crate::derived_diagnosis) fn own_or_batch_text(&self) -> Option<std::borrow::Cow<'_, str>> {
        if self.is_only_a_batch() { self.batch()? } else { &self.sql }.shown_text()
    }

    /// Whether anything tells which statement it is. Without that there is nothing that could be responsible.
    pub fn is_known(&self) -> bool {
        self.identity.is_some() || self.code.is_some() || self.query_hash.is_some() || self.sql.is_available()
    }

    fn redact(&mut self, grammar: &GrammarProfile) {
        self.texts_mut().for_each(|text| text.redact_for_grammar(grammar));
        let Self { identity, code, query_hash, history_name, object, sql, observed_at, history, text_from, inner_lock } =
            self;
        public((identity, code, query_hash, history_name, sql, observed_at, history, text_from));
        keep_name(object, grammar);
        *inner_lock = inner_lock.take().and_then(|inner| inner.redacted(grammar));
    }

    pub(super) fn texts(&self) -> impl Iterator<Item = &DefinitionPayload> {
        std::iter::once(&self.sql).chain(self.batch())
    }

    pub fn texts_mut(&mut self) -> impl Iterator<Item = &mut DefinitionPayload> {
        let batch = self.code.as_mut().and_then(|code| match &mut code.content {
            CodeContent::Batch { text } => Some(text),
            CodeContent::Unknown | CodeContent::Module { .. } => None,
        });
        std::iter::once(&mut self.sql).chain(batch)
    }

    fn is_valid(&self) -> bool {
        self.identity.as_ref().is_none_or(DerivedStatementIdentity::is_valid)
            && self.code.as_ref().is_none_or(|code| code.is_valid())
            && [&self.query_hash, &self.object].into_iter().flatten().all(|value| bounded(value))
            && self.history_name.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.sql.is_valid()
            && self.observed_at.as_deref().is_none_or(super::utc)
            && self.history.as_ref().is_none_or(DerivedHistoryMatch::is_valid)
            && self.text_from.as_ref().is_none_or(|read| read.capture.is_valid() && super::utc(&read.read_at))
            && self.inner_lock.as_ref().is_none_or(DerivedInnerLock::is_valid)
            && match (&self.identity, &self.history) {
                // Only the query history knows it, so the query and the text are the ones that were found there.
                (
                    Some(DerivedStatementIdentity::QueryHistory(query)),
                    Some(DerivedHistoryMatch::Exact { query: found, evidence, .. }),
                ) => query == found && has_its_definition(&self.sql, evidence),
                (Some(DerivedStatementIdentity::Recorded(id)), history) => match history {
                    Some(DerivedHistoryMatch::Recorded { family, evidence, has_its_text }) => {
                        let is_told =
                            if *has_its_text { is_measured(evidence) } else { has_its_definition(&self.sql, evidence) };
                        *id == family.id && is_told
                    }
                    _ => false,
                },
                (_, Some(DerivedHistoryMatch::Recorded { .. })) => false,
                _ => true,
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedStatementIdentity {
    /// The server's own name for a statement that ran, such as a handle and the place in its batch.
    Native(NativeIdentity),
    QueryHistory(NativeQueryIdentity),
    /// The row of its running totals.
    StatementCounters(NativeQueryIdentity),
    /// Every query that the source recorded for it, whatever IDs they have.
    Recorded(StatementId),
}

impl DerivedStatementIdentity {
    fn is_valid(&self) -> bool {
        match self {
            Self::Native(identity) => identity.is_valid(),
            Self::QueryHistory(query) | Self::StatementCounters(query) => query.is_valid(),
            // The family that has it is checked as a whole.
            Self::Recorded(_) => true,
        }
    }

    pub(super) fn label(&self) -> &str {
        match self {
            Self::Native(identity) => &identity.id,
            Self::QueryHistory(query) | Self::StatementCounters(query) => &query.query_id,
            Self::Recorded(statement) => statement.label(),
        }
    }
}

/// How a statement was found in the query history, from the weakest match to the strongest.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedHistoryMatch {
    /// All definitions of these captures were read, and none is this statement.
    NoMatch {
        captures: Vec<DiagnosticCaptureRef>,
    },
    /// Several queries fit, and nothing says which one ran.
    Ambiguous {
        queries: Vec<NativeQueryIdentity>,
        /// How many more there are.
        omitted_queries: u32,
        evidence: Vec<DiagnosticEvidenceRef>,
    },
    /// These queries have its hash. Which of them ran isn't known.
    Family {
        queries: Vec<NativeQueryIdentity>,
        /// How many more there are.
        omitted_queries: u32,
        evidence: Vec<DiagnosticEvidenceRef>,
    },
    Exact {
        query: NativeQueryIdentity,
        plans: Vec<DerivedHistoryPlan>,
        evidence: Vec<DiagnosticEvidenceRef>,
    },
    /// All of these queries are the statement, with their plans and with what each of them did.
    Recorded {
        family: Box<StatementFamily>,
        evidence: Vec<DiagnosticEvidenceRef>,
        /// The source writes the text next to the numbers, as a log of finished queries does. So no other row defines it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[ts(as = "Option<bool>", optional)]
        has_its_text: bool,
    },
}

impl DerivedHistoryMatch {
    /// The queries that are this statement, and their plans. Several that only fit aren't named, because a reader would take
    /// each of them for the one that ran.
    pub fn found(&self) -> (Vec<&NativeQueryIdentity>, Vec<&NativePlanIdentity>) {
        match self {
            Self::NoMatch { .. } | Self::Ambiguous { .. } => Default::default(),
            Self::Family { queries, .. } => (queries.iter().collect(), Vec::new()),
            Self::Exact { query, plans, .. } => (vec![query], plans.iter().map(|plan| &plan.identity).collect()),
            Self::Recorded { family, .. } => (
                family.members.iter().map(|member| &member.query).collect(),
                family.members.iter().flat_map(|member| &member.plans).collect(),
            ),
        }
    }

    fn evidence(&self) -> &[DiagnosticEvidenceRef] {
        match self {
            Self::NoMatch { .. } => &[],
            Self::Ambiguous { evidence, .. }
            | Self::Family { evidence, .. }
            | Self::Exact { evidence, .. }
            | Self::Recorded { evidence, .. } => evidence,
        }
    }

    fn is_valid(&self) -> bool {
        let receipts = self.evidence();
        match self {
            Self::NoMatch { captures } => !captures.is_empty() && captures.iter().all(DiagnosticCaptureRef::is_valid),
            Self::Ambiguous { queries, .. } => {
                queries.len() > 1 && queries.iter().all(NativeQueryIdentity::is_valid) && cited(receipts)
            }
            Self::Family { queries, .. } => {
                !queries.is_empty() && queries.iter().all(NativeQueryIdentity::is_valid) && cited(receipts)
            }
            Self::Exact { query, plans, .. } => {
                query.is_valid()
                    && plans.iter().all(|plan| plan.identity.is_valid() && plan.identity.query == *query)
                    && cited(receipts)
            }
            Self::Recorded { family, .. } => family.is_valid() && cited(receipts),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedHistoryPlan {
    pub identity: NativePlanIdentity,
    pub plan_hash: Option<String>,
    pub link: DerivedPlanLink,
}

/// Why a statement may be responsible. The list is closed: that a session ran it is no reason.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedStatementSupport {
    /// The plan it runs writes to the object that the others wait for: they wait for its open transaction, or for a page
    /// of that object.
    WritesBlockedObject,
    /// The server opened its transaction for this one statement. Whether something else of the session has the lock, such as
    /// an open cursor, isn't known.
    OwnTransaction,
    /// The transaction began in this request, which has several statements or whose text nobody read. So one of its
    /// statements has the lock.
    InRequest,
    /// The transaction began in this request, which has ended. So one of its statements has the lock.
    InLastRequest { basis: DerivedLockBasis },
    /// The transaction began before this request, which has ended and changes the object that the others wait for. An
    /// earlier request of the transaction can have taken the lock as well.
    LastRequestChangesObject,
    /// The same transaction was seen with it on that object earlier.
    SeenOnObject { observed_at: String, evidence: Vec<DiagnosticEvidenceRef> },
    /// It held part of what ran short, such as memory, workers or temporary space.
    HeldScarceResource,
    /// It was writing to the log, whose rate ran short. An earlier statement of its transaction can have written a part of
    /// what the transaction has.
    WritesLog,
    /// The same, and the server opened the transaction for this one statement. So nothing else has written in it.
    WritesLogAlone,
    /// The plan that the server kept for it shows the problem that the case describes.
    OwnPlan,
    /// Most of the measured work has its hash. Whether all of it is this one statement isn't known.
    MeasuredWork,
    /// It's one of the statements that needed the most of a storage that answered slowly.
    UsedStorage { used: StorageUse },
    /// It changed more than half of the rows that all statements changed between these two reads of the counters, and the
    /// trouble comes from changed rows. Nobody measured which of them the others waited for.
    ChangedMostRows { rows: Counter, of_all: Counter },
    /// A check found the problem in this statement.
    FoundByCheck,
}

impl DerivedStatementSupport {
    fn redact(&mut self) {
        match self {
            Self::WritesBlockedObject
            | Self::OwnTransaction
            | Self::InRequest
            | Self::LastRequestChangesObject
            | Self::HeldScarceResource
            | Self::WritesLog
            | Self::WritesLogAlone
            | Self::OwnPlan
            | Self::MeasuredWork
            | Self::FoundByCheck => {}
            Self::InLastRequest { basis } => public(basis),
            Self::SeenOnObject { observed_at, evidence } => public((observed_at, evidence)),
            Self::UsedStorage { used } => public(used),
            Self::ChangedMostRows { rows, of_all } => public((rows, of_all)),
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::WritesBlockedObject
            | Self::OwnTransaction
            | Self::InRequest
            | Self::InLastRequest { .. }
            | Self::LastRequestChangesObject
            | Self::HeldScarceResource
            | Self::WritesLog
            | Self::WritesLogAlone
            | Self::OwnPlan
            | Self::MeasuredWork
            | Self::FoundByCheck => true,
            Self::SeenOnObject { observed_at, evidence } => super::utc(observed_at) && cited(evidence),
            Self::UsedStorage { used } => used.is_valid(),
            Self::ChangedMostRows { rows, of_all } => rows <= of_all && of_all.get() - rows.get() < rows.get(),
        }
    }
}

/// How it is known that this statement, and not only its session, is responsible.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedStatementProof {
    /// The server measured this statement's own work.
    MeasuredWork,
    /// The task that the server names as the holder was running it.
    RunningTask,
    /// The memory or the workers were reserved for it.
    StatementReservation,
    /// The server opened the transaction for this one statement, nothing else ran in it, and it has what the others wait for.
    StatementTransaction { basis: DerivedLockBasis },
    /// The transaction began with this statement, which still ran. So whatever the transaction keeps, it keeps for it.
    WholeTransaction,
    /// The server's log shows that it asked for exactly this, and that nothing has taken it back.
    AskedForIt,
}

impl DerivedStatementProof {
    fn redact(&mut self) {
        match self {
            Self::MeasuredWork
            | Self::RunningTask
            | Self::StatementReservation
            | Self::WholeTransaction
            | Self::AskedForIt => {}
            Self::StatementTransaction { basis } => public(basis),
        }
    }

    /// Only the server's list of the locks shows it, and no row of the evidence has that. What somebody concludes from a
    /// transaction can stand in the row of the session itself.
    fn is_an_answer(&self) -> bool {
        matches!(self, Self::StatementTransaction { basis: DerivedLockBasis::ServerListed })
    }

    /// Only a statement that ran has a request, a task, a reservation or a transaction.
    fn fits_identity(&self, identity: &DerivedStatementIdentity) -> bool {
        matches!(self, Self::MeasuredWork | Self::AskedForIt) || matches!(identity, DerivedStatementIdentity::Native(_))
    }
}

/// The statements of a transaction that touch the object by their text and their plan. That is more than a loose candidate,
/// and it is no confirmation: which of them it is rests on how the SQL was read, not on a fact of the server.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedNarrowing {
    pub object: String,
    /// With a single one, it is the only statement of the transaction that touches the object.
    pub statements: Vec<DerivedStatement>,
    /// How many statements of the transaction were looked at to find these.
    pub checked: u32,
    /// How the server shows that the lock came from the request to which these belong. `None` if it doesn't.
    pub shown_by: Option<DerivedLockBasis>,
    /// When others waited for the object, and in which transaction the statements ran.
    pub relations: Vec<DerivedRelation>,
    pub evidence: Vec<DiagnosticEvidenceRef>,
}

impl DerivedNarrowing {
    /// One of them has the lock for as long as the transaction does.
    pub fn shown_for(&self) -> ShownFor {
        ShownFor::TheTransaction
    }

    pub(super) fn redact(&mut self, grammar: &GrammarProfile) {
        let Self { object, statements, checked, shown_by, relations, evidence } = self;
        relations.iter_mut().for_each(DerivedRelation::redact);
        public((checked, shown_by, evidence));
        statements.iter_mut().for_each(|statement| statement.redact(grammar));
        // What is no name of an object can be anything.
        if sanitize_deadlock_identifier(object, grammar).is_none() {
            *object = REDACTED_PLACEHOLDER.into();
        }
    }

    pub(super) fn receipts(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let history = self.statements.iter().filter_map(|statement| statement.history.as_ref());
        self.evidence.iter().chain(history.flat_map(DerivedHistoryMatch::evidence))
    }

    pub(super) fn is_valid(&self) -> bool {
        bounded(&self.object)
            && (1..=MAX_NARROWED_STATEMENTS).contains(&self.statements.len())
            && self.checked as usize >= self.statements.len()
            && self.statements.iter().all(DerivedStatement::is_valid)
            && are_named(&self.relations)
            && cited(&self.evidence)
    }
}

/// A reason, and the times for which it was tried to name the statement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedUnprovenAt {
    pub reason: DerivedUnproven,
    pub when: Vec<DerivedWhen>,
}

impl DerivedUnprovenAt {
    pub(super) fn is_valid(&self) -> bool {
        self.reason.is_valid() && !self.when.is_empty() && self.when.iter().all(DerivedWhen::is_valid)
    }
}

/// Why nobody can say which statement is responsible.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedUnproven {
    /// The session already ran something else when it was looked at.
    StatementChanged,
    /// The session or its transaction had ended before anybody looked.
    Ended,
    /// Nobody waited for it any more when it was looked at.
    WaitEnded,
    /// The transaction had run other statements before, and any of them can be it.
    EarlierStatements,
    /// The server shows that the lock belongs to something else, such as a cursor or the session itself, or to the statement
    /// around the one that ran.
    NotOfTheStatement,
    /// The session has something else that can hold the lock, such as an open cursor. Nothing shows that it does.
    AnotherHolderPossible,
    /// The server names no statement that the session ran.
    NoCurrentStatement,
    /// Several statements can be it, and too little is known of them to name a few.
    Indistinguishable,
    /// The server doesn't let this login look, or it doesn't keep what the look needs.
    Refused { refusal: SourceRefusal },
    /// None of its locks conflicts with what the other one asked for. Somebody ahead of it in the queue can be the reason.
    QueuedBehindAnother,
    /// The server doesn't show this login how the request was started. So nobody knows whether another statement, for
    /// example one with a trigger, runs around this one.
    StartNotShown,
    /// Another statement started this one, for example through a trigger, and it can have taken the lock.
    InsideAnotherStatement,
    /// The server answered without a value that the proof needs.
    AnswerIncomplete,
    /// More sessions blocked others than one look takes.
    NotAsked,
    /// Nobody tried on a real server whether the proof is right for this kind of lock. The kind comes only from the server's
    /// own column for it. A lock's name or description can hold what an application chose, and no later check can tell.
    UntestedLock { native_kind: String },
    /// Nobody checked on a real server what it shows in this situation, such as several requests in one session. The words
    /// come from the server's own column too, or from its owner here.
    UntestedSituation { native_kind: String },
    /// The look was skipped, or it didn't finish.
    ReadStopped { stop: CollectionStop },
}

impl DerivedUnproven {
    /// The server's word for a kind stays. Anything else in its place can come from the data, such as the key of a lock.
    pub(super) fn redact(&mut self) {
        match self {
            Self::UntestedLock { native_kind } | Self::UntestedSituation { native_kind } => close_words(native_kind),
            // The names of a right, a setting or a release, and causes of our own.
            Self::Refused { refusal } => public(refusal),
            Self::ReadStopped { stop } => public(stop),
            Self::StatementChanged
            | Self::Ended
            | Self::WaitEnded
            | Self::EarlierStatements
            | Self::NotOfTheStatement
            | Self::AnotherHolderPossible
            | Self::NoCurrentStatement
            | Self::Indistinguishable
            | Self::QueuedBehindAnother
            | Self::StartNotShown
            | Self::InsideAnotherStatement
            | Self::AnswerIncomplete
            | Self::NotAsked => {}
        }
    }

    pub(crate) fn is_valid(&self) -> bool {
        match self {
            Self::UntestedLock { native_kind } | Self::UntestedSituation { native_kind } => bounded(native_kind),
            Self::Refused { refusal: SourceRefusal::MissingRight { rights, .. } } => {
                !rights.is_empty() && rights.iter().all(|right| bounded(right))
            }
            Self::Refused { refusal: refusal @ SourceRefusal::SwitchedOff { setting, .. } } => {
                bounded(setting) && bounded(&refusal.message().render()) && refusal.is_worded()
            }
            Self::Refused { refusal: refusal @ SourceRefusal::NotSetUp { needs, .. } } => {
                bounded(needs) && bounded(&refusal.message().render()) && refusal.is_worded()
            }
            _ => true,
        }
    }
}

/// A statement that evidence links to the cause of a wait, or of work that was measured. Nobody can make one without
/// saying of which: a proof that names no time would count for every one. Reading a stored one passes the same check.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(try_from = "ResponsibleStatementWire")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ResponsibleStatement {
    statement: DerivedStatement,
    relations: Vec<DerivedRelation>,
    proof: DerivedStatementProof,
    evidence: Vec<DiagnosticEvidenceRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponsibleStatementWire {
    statement: DerivedStatement,
    relations: Vec<DerivedRelation>,
    proof: DerivedStatementProof,
    evidence: Vec<DiagnosticEvidenceRef>,
}

impl TryFrom<ResponsibleStatementWire> for ResponsibleStatement {
    type Error = culprit_model::Error;
    fn try_from(wire: ResponsibleStatementWire) -> Result<Self> {
        let ResponsibleStatementWire { statement, relations, proof, evidence } = wire;
        Self { statement, relations, proof, evidence }.checked()
    }
}

impl ResponsibleStatement {
    pub fn new(
        identity: DerivedStatementIdentity,
        statement: DerivedStatement,
        relations: Vec<DerivedRelation>,
        proof: DerivedStatementProof,
        evidence: Vec<DiagnosticEvidenceRef>,
    ) -> Result<Self> {
        let statement = DerivedStatement { identity: Some(identity), ..statement };
        Self { statement, relations, proof, evidence }.checked()
    }

    pub fn statement(&self) -> &DerivedStatement {
        &self.statement
    }
    /// What the proof was seen with. It counts for nothing else.
    pub fn relations(&self) -> &[DerivedRelation] {
        &self.relations
    }
    pub fn proof(&self) -> &DerivedStatementProof {
        &self.proof
    }
    pub fn evidence(&self) -> &[DiagnosticEvidenceRef] {
        &self.evidence
    }

    /// The same proof for only these waits. `None` if it explains none of them.
    pub fn only_for(&self, explains: impl Fn(&DerivedRelation) -> bool) -> Option<Self> {
        let relations: Vec<_> = self.relations.iter().filter(|relation| explains(relation)).cloned().collect();
        (!relations.is_empty()).then(|| Self { relations, ..self.clone() })
    }

    /// Leaves out the rows that show nothing that it still names.
    pub fn forget_rows(&mut self, is_gone: impl Fn(&DiagnosticEvidenceRef) -> bool) {
        forget_rows(&mut self.evidence, is_gone);
    }

    fn redact(&mut self, grammar: &GrammarProfile) {
        let Self { statement, relations, proof, evidence } = self;
        relations.iter_mut().for_each(DerivedRelation::redact);
        public(evidence);
        statement.redact(grammar);
        proof.redact();
    }

    fn is_valid(&self) -> bool {
        self.statement.is_valid()
            && self.statement.identity.as_ref().is_some_and(|identity| self.proof.fits_identity(identity))
            && are_named(&self.relations)
            && cited(&self.evidence)
            && (!self.proof.is_an_answer() || self.relations.iter().all(|relation| relation.said_in.is_some()))
    }

    fn checked(self) -> Result<Self> {
        self.is_valid().then_some(self).ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))
    }
}

/// A proof or a reason of an unknown time counts for none, so nobody may give one.
fn are_named(relations: &[DerivedRelation]) -> bool {
    !relations.is_empty()
        && relations.iter().all(|relation| relation.is_valid() && relation.when != DerivedWhen::Unknown)
}

/// One row always stays, because nothing is said without one.
pub fn forget_rows(evidence: &mut Vec<DiagnosticEvidenceRef>, is_gone: impl Fn(&DiagnosticEvidenceRef) -> bool) {
    let last = evidence.last().cloned();
    evidence.retain(|row| !is_gone(row));
    if evidence.is_empty() {
        evidence.extend(last);
    }
}

pub(super) fn cited(evidence: &[DiagnosticEvidenceRef]) -> bool {
    !evidence.is_empty() && valid_receipts(evidence)
}
