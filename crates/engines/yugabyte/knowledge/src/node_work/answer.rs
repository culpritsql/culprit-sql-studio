//! What the node says about everybody who worked there, as an incident tells it.
use super::{NODE_WORK_SOURCE, NodeTrouble, NodeWork, NodeWorker};
use crate::row::invalid;
use culprit_model::{
    ActivityKey, NativeActivityIdentity, Result, SourceState,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    i18n::{Message, MessageValue},
    locate_error, message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    activity::ActivityWaitOwner,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{
            DerivedActor, DerivedParticipant, DerivedParticipantStatement, DerivedRelation, DerivedStatement,
            DerivedStatementIdentity, DerivedStatementSupport, DerivedWhen,
        },
    },
    source_read::{ReadAuthority, SeenWork, SnapshotReceipts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Whoever did less than this part of what the busiest one did only happened to be there, too.
const SMALL_PART: u64 = 10;
/// Fewer calls than one every two seconds are no load, and neither are one or two.
const FEW_CALLS: u64 = 3;
const SECONDS_FOR_A_CALL: f64 = 2.0;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct NodeWorkAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
    pub observation: DiagnosticEvidenceRef,
    pub work: NodeWork,
}

impl SeenWork for NodeWorkAnswer {
    /// It is about a node, and not about one session that somebody asked for.
    fn saw_work_at(&self) -> Option<&str> {
        None
    }
}

impl NodeWorkAnswer {
    pub fn from_row(read: SnapshotReceipts, (observation, work): (&DiagnosticEvidenceRef, &NodeWork)) -> Result<Self> {
        let answer = Self {
            basis: read.basis,
            basis_context: read.basis_context,
            result: read.result,
            result_context: read.result_context,
            source_state: read.source_state,
            observation: observation.clone(),
            work: work.clone(),
        };
        answer.is_valid().then_some(answer).ok_or_else(|| locate_error!(invalid()))
    }

    pub fn is_valid(&self) -> bool {
        let authority = ReadAuthority::Node;
        self.result.follows_local_read(crate::ID, authority, &self.basis, &self.basis_context, &self.result_context)
            && self.result.admits_operational_singleton(NODE_WORK_SOURCE, self.source_state, Some(&self.observation))
            && self
                .observation
                .singleton_operational_key(NODE_WORK_SOURCE)
                .is_some_and(|key| self.work.key().is_ok_and(|own| own == key))
            && self.work.matches_read(&self.result_context)
    }

    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.basis, &self.observation].into_iter()
    }

    /// The largest part first. If nobody did much, a sentence says that.
    pub fn words(&self) -> Vec<Message> {
        let blamed: Vec<_> = self.work.blamed().map(|worker| self.work.part_of(worker)).collect();
        if blamed.is_empty() { vec![self.work.nobody()] } else { blamed }
    }

    pub fn retained_explanation(&self) -> Result<IncidentExplanation> {
        let mut incident = IncidentExplanation::default();
        if let Some(ended) = self.work.workers.iter().find(|worker| worker.ended) {
            incident.claim(DerivedClaimKind::Observed, self.work.of_the_ended_one(ended));
        }
        for worker in self.work.blamed() {
            incident.claim(DerivedClaimKind::Supports, self.work.part_of(worker));
            incident.participants.add(self.contributor(worker)?)?;
        }
        if incident.participants.is_empty() {
            incident.add_limitation(self.work.nobody());
        }
        Ok(incident)
    }

    fn contributor(&self, worker: &NodeWorker) -> Result<DerivedParticipant> {
        let request = &self.work.request;
        let when = DerivedWhen::measured(&request.from, &request.until).ok_or_else(|| locate_error!(invalid()))?;
        let actor = worker.session.clone().map(|id| match &worker.started_at {
            Some(started) => DerivedActor::Activity(ActivityKey {
                session: NativeActivityIdentity { id, generation: started.clone() },
                request: None,
                transaction: None,
            }),
            None => DerivedActor::WaitOwner(ActivityWaitOwner::Session { id, generation: None }),
        });
        let mut session = DerivedParticipant::new(actor, when.clone(), [Role::Contributor])
            .reported_by(Some(worker.client.clone()), self.observation.clone());
        let statement = DerivedStatement {
            identity: worker.counted_query().cloned().map(DerivedStatementIdentity::StatementCounters),
            ..DerivedStatement::new(worker.shown_statement())
        };
        session.statements.push(DerivedParticipantStatement::Current { statement });
        Ok(session.supported_in(DerivedRelation::at(when), &DerivedStatementSupport::HeldScarceResource))
    }
}

impl NodeWork {
    /// Everybody whose part is large enough to matter. The query whose process was killed isn't blamed for its own end, but
    /// next to it a small one stays small.
    pub(super) fn blamed(&self) -> impl Iterator<Item = &NodeWorker> {
        let largest = self.workers.iter().map(|worker| worker.amount.get()).max().unwrap_or_default();
        let least = match self.request.trouble {
            NodeTrouble::SlowStorage { .. } => {
                FEW_CALLS.max((self.request.seconds() / SECONDS_FOR_A_CALL).ceil() as u64)
            }
            NodeTrouble::KilledProcess { .. } => 1,
        };
        self.workers.iter().filter(move |worker| {
            let amount = worker.amount.get();
            let is_known = worker.who().is_some();
            is_known && !worker.ended && amount >= least && amount.saturating_mul(SMALL_PART) >= largest
        })
    }

    pub(super) fn part_of(&self, worker: &NodeWorker) -> Message {
        let (node, query) = (&self.request.node, worker.named_query());
        let who = MessageValue::name(&worker.who().unwrap_or_default());
        let [from, until] = self.time();
        let said = match self.request.trouble {
            NodeTrouble::SlowStorage { .. } => {
                let share = MessageValue::Percent(worker.amount.get() as f64 / self.total.get() as f64);
                let same = if worker.same_tablets == Some(true) { "yes" } else { "other" };
                message!(
                    "incident.ysql.node_work.storage",
                    who = who,
                    share = share,
                    node = node,
                    from = from,
                    until = until,
                    query = query,
                    same_tablets = MessageValue::keyword(same)
                )
            }
            NodeTrouble::KilledProcess { .. } => message!(
                "incident.ysql.node_work.memory",
                who = who,
                bytes = MessageValue::Bytes(worker.amount.get() as f64),
                node = node,
                until = until,
                query = query
            ),
        };
        self.with_application(worker, said)
    }

    fn of_the_ended_one(&self, worker: &NodeWorker) -> Message {
        let said = message!(
            "incident.ysql.node_work.ended",
            who = MessageValue::name(&worker.who().unwrap_or_default()),
            bytes = MessageValue::Bytes(worker.amount.get() as f64),
            query = worker.named_query()
        );
        self.with_application(worker, said)
    }

    /// If nobody can name the application, a sentence says why.
    fn with_application(&self, worker: &NodeWorker, said: Message) -> Message {
        if named(&worker.client.application).is_some() {
            return said;
        }
        let node = &self.request.node;
        let on = worker.session.as_deref().and_then(|session| session.split_once('/')).map(|(node, _)| node);
        let why = match on {
            None => "unknown",
            Some(on) if on != node => "elsewhere",
            Some(_) if worker.started_at.is_none() => "ended",
            Some(_) => "unnamed",
        };
        let why = MessageValue::keyword(why);
        let node = on.unwrap_or(node);
        Message::append_paragraph(said, message!("incident.ysql.node_work.no_application", why = why, node = node))
    }

    pub(super) fn nobody(&self) -> Message {
        let node = &self.request.node;
        let [from, until] = self.time();
        match self.request.trouble {
            NodeTrouble::SlowStorage { .. } => {
                message!("incident.ysql.node_work.nobody.storage", node = node, from = from, until = until)
            }
            NodeTrouble::KilledProcess { .. } => {
                message!("incident.ysql.node_work.nobody.memory", node = node, from = from, until = until)
            }
        }
    }

    fn time(&self) -> [MessageValue; 2] {
        [&self.request.from, &self.request.until].map(|at| MessageValue::Timestamp(at.clone()))
    }
}

impl NodeWorker {
    /// A bare number would be hidden like a value of a statement.
    fn named_query(&self) -> MessageValue {
        MessageValue::name(&self.query.query_id)
    }

    pub(super) fn shown_statement(&self) -> DefinitionPayload {
        let gone = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SessionMovedOn };
        self.statement.clone().unwrap_or(gone)
    }

    /// The application, the login and the address, as far as the node knows them, and otherwise the session.
    pub(super) fn who(&self) -> Option<String> {
        let client = &self.client;
        let login = match (named(&client.user), named(&client.host)) {
            (Some(login), Some(host)) => Some(format!("{login}@{host}")),
            (login, host) => login.or(host),
        };
        let known: Vec<_> = [named(&client.application), login].into_iter().flatten().collect();
        if known.is_empty() { self.session.clone() } else { Some(known.join(", ")) }
    }
}

fn named(name: &Option<culprit_model::ClientName>) -> Option<String> {
    name.as_deref().filter(|name| !name.trim().is_empty()).map(str::to_owned)
}
