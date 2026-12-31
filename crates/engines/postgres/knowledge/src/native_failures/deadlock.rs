//! What PostgreSQL's log says of a deadlock: the processes, and the locks on which each waited for the next.
use super::PostgresLogFailureObservation;
use crate::family::server_log::{LogRecord, OwnDeadlock, native_identifier, native_text, process_id};
use culprit_model::{
    Digest, EngineOwners, GrammarProfile, Result,
    i18n::Message,
    message,
    plan::{
        DefinitionPayload,
        deadlock::{Deadlock, DeadlockPattern, DeadlockProcess, DeadlockResource, LockHolder},
    },
    redact::public,
    sql::{redact_identifier_chain_for_grammar, redact_sql_for_grammar},
};
use culprit_postgres_portable::{
    ID, PRIMARY_PRODUCT, PROFILE,
    plan::{
        MAX_POSTGRES_DEADLOCK_EDGES,
        deadlocks::{DeadlockLogContext, parse_deadlock_details},
        postgres_deadlock_cycle_is_valid, postgres_log_lock_mode_is_valid,
    },
};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

const MAX_LABEL_BYTES: usize = 1024;
const MAX_STATEMENT_BYTES: usize = 64 * 1024;
const MAX_GRAPH_BYTES: usize = 256 * 1024;

fn is_process(value: &str) -> bool {
    process_id(value) && value != "0"
}

/// Only native graph inputs are retained. Translated explanations and fixes are derived on read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = ID)]
pub struct PostgresLogDeadlock {
    /// Made when the log was read, because a shared copy lacks the numbers that it comes from.
    pub id: Digest,
    pub processes: Vec<PostgresLogDeadlockProcess>,
    pub resources: Vec<PostgresLogDeadlockResource>,
    pub pattern: DeadlockPattern,
}
impl PostgresLogDeadlock {
    /// PostgreSQL puts arbitrary DETAIL text between the lock mode and the blocking PID. The participant
    /// edges carry the cycle; this native description is not a trusted resource identifier.
    fn redact_resources(&mut self) {
        for (index, resource) in self.resources.iter_mut().enumerate() {
            resource.native_id = format!("r{}", index + 1);
            resource.kind = culprit_model::plan::deadlock::disclosure::resource_kind(&resource.kind).into();
            resource.relation = resource
                .relation
                .as_deref()
                .and_then(|name| redact_identifier_chain_for_grammar(name, PROFILE.grammar()));
        }
    }

    fn is_valid(&self) -> bool {
        let participants: BTreeSet<_> = self.processes.iter().map(|process| process.process_id.as_str()).collect();
        !self.processes.is_empty()
            && self.processes.len() <= MAX_POSTGRES_DEADLOCK_EDGES
            && participants.len() == self.processes.len()
            && self.processes.iter().filter(|process| process.victim).count() <= 1
            && self.processes.iter().all(|process| {
                is_process(&process.process_id)
                    && process.wait_mode.as_deref().is_none_or(postgres_log_lock_mode_is_valid)
                    && process.statement.as_ref().is_none_or(|sql| process.victim && sql.len() <= MAX_STATEMENT_BYTES)
            })
            && self.resources.len() == self.processes.len()
            && self.resources.iter().all(|resource| {
                native_text(&resource.native_id, MAX_LABEL_BYTES)
                    && native_text(&resource.kind, 128)
                    && resource.relation.as_deref().is_none_or(|value| native_identifier(value, MAX_LABEL_BYTES))
                    && participants.contains(resource.holder.as_str())
                    && participants.contains(resource.waiter.as_str())
                    && postgres_log_lock_mode_is_valid(&resource.wait_mode)
            })
            && self.processes.iter().all(|process| {
                let mut waits = self.resources.iter().filter(|resource| resource.waiter == process.process_id);
                matches!((waits.next(), waits.next()), (Some(wait), None)
                    if process.wait_mode.as_deref() == Some(wait.wait_mode.as_str()))
            })
            && postgres_deadlock_cycle_is_valid(
                self.resources.iter().map(|resource| (resource.waiter.as_str(), resource.holder.as_str())),
            )
            && self.context_bytes() <= MAX_GRAPH_BYTES
    }

    fn context_bytes(&self) -> usize {
        self.processes
            .iter()
            .map(|process| {
                process.process_id.len()
                    + process.wait_mode.as_ref().map_or(0, String::len)
                    + process.statement.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
            + self
                .resources
                .iter()
                .map(|resource| {
                    resource.native_id.len()
                        + resource.kind.len()
                        + resource.relation.as_ref().map_or(0, String::len)
                        + resource.holder.len()
                        + resource.waiter.len()
                        + resource.wait_mode.len()
                })
                .sum::<usize>()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PostgresLogDeadlockProcess {
    pub process_id: String,
    pub victim: bool,
    pub wait_mode: Option<String>,
    /// Only the reporting backend's separate native statement is attributed; other participants remain unresolved.
    pub statement: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PostgresLogDeadlockResource {
    pub native_id: String,
    pub kind: String,
    pub relation: Option<String>,
    pub holder: String,
    pub waiter: String,
    pub wait_mode: String,
}

impl OwnDeadlock for PostgresLogDeadlock {
    fn product() -> &'static str {
        PRIMARY_PRODUCT.label
    }

    fn grammar() -> &'static GrammarProfile {
        PROFILE.grammar()
    }

    fn read(record: &LogRecord) -> Option<Self> {
        let context = DeadlockLogContext {
            context: record.context.as_deref(),
            reporter: record.process_id.as_deref(),
            // The failure has its beginning.
            statement: record.statement.as_deref().filter(|sql| sql.len() <= MAX_STATEMENT_BYTES),
            logged_at: &record.timestamp,
            at: record.timestamp_utc.clone(),
        };
        safe_graph(parse_deadlock_details(record.detail.as_deref()?, context)?).ok()
    }

    fn fits(&self, failure: &PostgresLogFailureObservation) -> bool {
        self.is_valid()
            && self.processes.iter().all(|process| {
                process.victim == (failure.process_id.as_deref() == Some(process.process_id.as_str()))
                    && process.statement.as_ref().is_none_or(|statement| {
                        process.victim
                            && matches!(&failure.statement,
                                DefinitionPayload::Available { text, .. } if text == statement)
                    })
            })
    }

    fn redact(&mut self) {
        let Self { id, processes, resources, pattern } = self;
        public((id, resources, pattern));
        for PostgresLogDeadlockProcess { process_id, victim, wait_mode, statement } in processes {
            public((process_id, victim, wait_mode));
            *statement = statement.as_deref().map(|sql| redact_sql_for_grammar(sql, PROFILE.grammar()));
        }
    }

    fn redact_for_sharing(&mut self) {
        self.redact_resources();
    }

    /// The log knows the client and the statement of the session that failed, and only the process IDs of the others.
    fn graph(&self, failure: &PostgresLogFailureObservation) -> Deadlock {
        let process = |known: &PostgresLogDeadlockProcess| {
            let own = known.victim.then_some(&failure.client);
            DeadlockProcess {
                id: known.process_id.clone(),
                session: Some(known.process_id.clone()),
                victim: known.victim,
                statement: known.statement.clone(),
                login: own.and_then(|client| client.user.clone()),
                host: own.and_then(|client| client.host.clone()),
                application: own.and_then(|client| client.application.clone()),
                database: failure.database.clone().filter(|_| known.victim),
                wait_mode: known.wait_mode.clone(),
                ..DeadlockProcess::default()
            }
        };
        let resource = |lock: &PostgresLogDeadlockResource| DeadlockResource {
            id: lock.native_id.clone(),
            kind: lock.kind.clone(),
            object: lock.relation.clone(),
            index: None,
            holders: vec![LockHolder { process: lock.holder.clone(), mode: None }],
            waiters: vec![LockHolder { process: lock.waiter.clone(), mode: Some(lock.wait_mode.clone()) }],
        };
        let processes = self.processes.iter().map(process).collect();
        let resources = self.resources.iter().map(resource).collect();
        let at = failure.timestamp_utc.clone();
        Deadlock::with_id(self.id.clone(), "postgres-structured-log", at, processes, resources)
    }

    fn explanation(&self) -> Message {
        message!("view.native_failures.deadlock.postgres", pattern = self.pattern.label())
    }
}

fn safe_graph(graph: Deadlock) -> Result<PostgresLogDeadlock> {
    let mut resources = Vec::with_capacity(graph.resources.len());
    for resource in graph.resources {
        let ([holder], [waiter]) = (resource.holders.as_slice(), resource.waiters.as_slice()) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        resources.push(PostgresLogDeadlockResource {
            native_id: resource.id,
            kind: resource.kind,
            relation: resource.object,
            holder: holder.process.clone(),
            waiter: waiter.process.clone(),
            wait_mode: waiter.mode.clone().ok_or_else(|| CollectionStop::InvalidPage.error())?,
        });
    }
    Ok(PostgresLogDeadlock {
        id: Digest::parse(&graph.id)?,
        processes: graph
            .processes
            .into_iter()
            .map(|process| PostgresLogDeadlockProcess {
                process_id: process.id,
                victim: process.victim,
                wait_mode: process.wait_mode,
                statement: process.statement.as_deref().map(|sql| redact_sql_for_grammar(sql, PROFILE.grammar())),
            })
            .collect(),
        resources,
        pattern: graph.pattern,
    })
}

#[cfg(test)]
mod tests;
