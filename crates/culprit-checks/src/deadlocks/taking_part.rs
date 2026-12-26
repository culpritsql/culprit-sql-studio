//! Who took part in a deadlock, which locks they held, and which ones they waited for.
//!
//! Each of them held up another one, so nobody is the head. A server reports the statement that waited. It doesn't say
//! which statement took the lock that the others waited for.
use crate::blocking::largest_that_fits;
use culprit_model::{
    Engine, NativeIdentity, Result, UtcInstant,
    derived_diagnosis::{DerivedParticipantRole as Role, DerivedSessionState, DerivedWaitBasis},
    plan::{
        ActivityClient, DefinitionPayload, PayloadUnavailable,
        deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder},
    },
};
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticEvidenceRef,
    activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
    derived_diagnosis::participants::{
        DerivedActor, DerivedParticipant, DerivedParticipantStatement, DerivedParticipants, DerivedSighting,
        DerivedStatement, DerivedWaitBlocker, DerivedWaitEdge, DerivedWaitResource, DerivedWhen, MAX_WAIT_EDGES, text,
    },
};

/// The victims come first, then the others in the order in which the server reported them.
pub fn taking_part(graph: &Deadlock, owner: Engine, receipt: &DiagnosticEvidenceRef) -> Result<DerivedParticipants> {
    let at = graph.at.as_deref().and_then(|at| UtcInstant::parse(at).ok()).map(|at| at.canonical());
    let sessions = sessions(graph);
    let case = Case { waits: waits(graph, &sessions), sessions, owner, at, receipt };
    largest_that_fits(|most| case.listing(most))
}

struct Case<'g> {
    sessions: Vec<Session<'g>>,
    waits: Vec<Wait<'g>>,
    owner: Engine,
    at: Option<String>,
    receipt: &'g DiagnosticEvidenceRef,
}

/// A query that runs in parallel has several processes, and all of them belong to one session.
struct Session<'g>(Vec<&'g DeadlockProcess>);

/// `None` is a process that the server names in a lock and doesn't describe.
struct Wait<'g> {
    waiter: Option<usize>,
    holder: Option<usize>,
    waited: &'g LockHolder,
    held: &'g LockHolder,
    lock: &'g DeadlockResource,
    /// Counted from 1, as in the names that a shared graph gives its locks.
    place: u32,
}

fn sessions(graph: &Deadlock) -> Vec<Session<'_>> {
    let mut sessions: Vec<Session<'_>> = Vec::new();
    for process in &graph.processes {
        let is_same = |known: &&mut Session<'_>| process.session.is_some() && known.0[0].session == process.session;
        match sessions.iter_mut().find(is_same) {
            Some(known) => known.0.push(process),
            None => sessions.push(Session(vec![process])),
        }
    }
    sessions.sort_by_key(|session| !session.is_victim());
    sessions
}

/// Processes of one session can wait for each other. That is no wait for somebody else.
fn waits<'g>(graph: &'g Deadlock, sessions: &[Session<'_>]) -> Vec<Wait<'g>> {
    let session_of = |lock: &LockHolder| sessions.iter().position(|session| session.has(&lock.process));
    let mut waits = Vec::new();
    for (lock, place) in graph.resources.iter().zip(1..) {
        for waited in &lock.waiters {
            for held in &lock.holders {
                let (waiter, holder) = (session_of(waited), session_of(held));
                if waited.process != held.process && (waiter.is_none() || waiter != holder) {
                    waits.push(Wait { waiter, holder, waited, held, lock, place });
                }
            }
        }
    }
    waits
}

impl Session<'_> {
    fn is_victim(&self) -> bool {
        self.0.iter().any(|process| process.victim)
    }

    fn has(&self, process: &str) -> bool {
        self.0.iter().any(|known| known.id == process)
    }

    fn first<T>(&self, value: impl Fn(&DeadlockProcess) -> Option<T>) -> Option<T> {
        self.0.iter().find_map(|process| value(process))
    }

    /// A deadlock names a session by its number and never says when it began.
    fn actor(&self) -> Option<DerivedActor> {
        let owner = ActivityWaitOwner::Session { id: self.0[0].session.clone()?, generation: None };
        owner.is_valid().then_some(DerivedActor::WaitOwner(owner))
    }

    fn client(&self) -> Option<ActivityClient> {
        let client = ActivityClient {
            application: self.first(|process| process.application.clone()),
            user: self.first(|process| process.login.clone()),
            host: self.first(|process| process.host.clone()),
        };
        (client != ActivityClient::default() && client.is_valid()).then_some(client)
    }
}

impl Case<'_> {
    fn listing(&self, most: usize) -> Result<DerivedParticipants> {
        let mut taken = DerivedParticipants::default();
        let mut listed = Vec::new();
        for session in self.sessions.iter().take(most) {
            listed.push(taken.add(self.participant(session))?);
        }
        let id = |session: Option<usize>| session.and_then(|session| listed.get(session)).cloned();
        for wait in &self.waits {
            let edge = self.edge(wait, id(wait.waiter), id(wait.holder));
            match edge.filter(|_| taken.edges.len() < MAX_WAIT_EDGES) {
                Some(edge) if taken.edges.contains(&edge) => {}
                Some(edge) => taken.connect(edge)?,
                None => taken.omitted_edges = taken.omitted_edges.saturating_add(1),
            }
        }
        taken.omitted_entries = u32::try_from(self.sessions.len() - listed.len()).unwrap_or(u32::MAX);
        Ok(taken)
    }

    fn participant(&self, session: &Session<'_>) -> DerivedParticipant {
        // A query whose own processes waited for each other held up nobody else.
        let held_up_others = self.sessions.len() > 1;
        let is_affected = session.is_victim() || !held_up_others;
        let roles = [is_affected.then_some(Role::Affected), held_up_others.then_some(Role::IntermediateBlocker)];
        let when = self.at.clone().map_or(DerivedWhen::Unknown, DerivedWhen::look);
        let mut participant = DerivedParticipant::new(session.actor(), when, roles.into_iter().flatten());
        if let Some(statement) = session.0.iter().find_map(|process| self.waited_with(process)) {
            participant.statements.push(if is_affected {
                DerivedParticipantStatement::Suffered { statement }
            } else {
                DerivedParticipantStatement::Current { statement }
            });
        }
        participant.client = session.client();
        participant.evidence.push(self.receipt.clone());
        participant.sightings.extend(self.at.as_deref().map(|at| DerivedSighting {
            state: Some(DerivedSessionState::Waiting),
            database: session.first(|process| text(process.database.as_ref())),
            ..DerivedSighting::new(at, Some(true), self.receipt.clone())
        }));
        participant
    }

    /// The query history knows it under its hash and has its text, also if the server had only the text of the batch.
    fn waited_with(&self, process: &DeadlockProcess) -> Option<DerivedStatement> {
        let sql = process.statement.as_deref().filter(|sql| !sql.trim().is_empty());
        if sql.is_none() && process.query_hash.is_none() {
            return None;
        }
        let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        let text = sql.map_or(missing.clone(), |sql| DefinitionPayload::sql_with_grammar(sql, self.owner.grammar()));
        let mut statement = match &process.batch_handle {
            Some(handle) => DerivedStatement {
                code: Some(RequestCode {
                    identity: CodeIdentity::new(NativeIdentity::new(handle)),
                    content: CodeContent::Batch { text },
                    phase: CodePhase::Unknown,
                }),
                ..DerivedStatement::new(missing)
            },
            None => DerivedStatement::new(text),
        };
        statement.query_hash.clone_from(&process.query_hash);
        statement.observed_at.clone_from(&self.at);
        Some(statement)
    }

    /// `None` if one end isn't listed, or if nobody knows when it was.
    fn edge(&self, wait: &Wait<'_>, waiter: Option<String>, holder: Option<String>) -> Option<DerivedWaitEdge> {
        let held_mode = text(wait.held.mode.as_ref());
        // The server's own name of a lock can hold the key of a row or a value that the application chose.
        let resource = DerivedWaitResource::GraphLock { lock: wait.lock.kind.clone(), place: wait.place };
        Some(DerivedWaitEdge {
            waiter: waiter?,
            blocker: DerivedWaitBlocker::Participant { id: holder? },
            observed_at: self.at.clone()?,
            wait_type: None,
            mode: text(wait.waited.mode.as_ref()),
            basis: if held_mode.is_some() { DerivedWaitBasis::LockPair } else { DerivedWaitBasis::EngineReported },
            held_mode,
            resource: (!wait.lock.kind.is_empty()).then_some(resource),
            object: text(wait.lock.object.as_ref()),
            index: text(wait.lock.index.as_ref()),
            object_kind: None,
            being_changed: None,
            elapsed_ms: None,
            evidence: vec![self.receipt.clone()],
        })
    }
}

#[cfg(test)]
mod tests;
