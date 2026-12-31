//! The failures in the log of a YugabyteDB node. The family reads them, and YugabyteDB adds what it says of a deadlock.
use crate::family::server_log::{LogFailure, LogRecord, OwnDeadlock};
use culprit_model::{
    Digest, EngineOwners, GrammarProfile, SharedResourceKind,
    i18n::{Message, MessageValue},
    message,
    native_failures::NativeFailureBatch,
    plan::{
        DefinitionPayload,
        deadlock::{Deadlock, DeadlockIdentity, DeadlockParticipant, DeadlockProcess},
    },
    redact::public,
};
use culprit_protocol::derived_diagnosis::participants::MAX_PARTICIPANTS;
use culprit_yugabyte_portable::{ID, PRIMARY_PRODUCT, PROFILE};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[cfg(test)]
mod tests;

pub type YugabyteLogFailureObservation = LogFailure<YugabyteLogDeadlock>;
pub type YugabyteLogFailuresSnapshot = NativeFailureBatch<YugabyteLogFailureObservation>;

/// A node writes the IDs of the transactions that waited for each other, and nothing else about them that a person needs.
/// https://github.com/yugabyte/yugabyte-db/blob/v2026.1.2.0/src/yb/docdb/deadlock_detector.cc
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = ID)]
pub struct YugabyteLogDeadlock {
    /// The first is the one that the server ended.
    pub transactions: Vec<String>,
}

impl YugabyteLogDeadlock {
    /// "Transaction 2 aborted due to a deadlock: <17…>1-><17…>2-><17…>3->: kDeadlock [read committed]". In front of each ID is
    /// when the transaction started, or that it belongs to a whole session.
    fn told_by(text: &str) -> Option<Self> {
        let (ended, circle) = text.split_once(" aborted due to a deadlock: ")?;
        let (circle, _) = circle.rsplit_once("->")?;
        let id = |said: &str| said.rsplit(['>', ']', ' ']).next().unwrap_or_default().to_owned();
        let mut transactions: Vec<_> = circle.split("->").map(id).collect();
        let first = transactions.iter().position(|one| *one == id(ended))?;
        transactions.rotate_left(first);
        Some(Self { transactions }).filter(Self::is_valid)
    }

    fn is_valid(&self) -> bool {
        let known: BTreeSet<_> = self.transactions.iter().collect();
        (2..=MAX_PARTICIPANTS).contains(&self.transactions.len())
            && known.len() == self.transactions.len()
            && self.transactions.iter().all(|id| is_uuid(id))
    }
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

impl OwnDeadlock for YugabyteLogDeadlock {
    const LOGGED_BY: SharedResourceKind = SharedResourceKind::Node;

    fn product() -> &'static str {
        PRIMARY_PRODUCT.label
    }

    fn grammar() -> &'static GrammarProfile {
        PROFILE.grammar()
    }

    /// A node has codes of its own for what goes wrong between nodes. 2025.2 logs the code of PostgreSQL that the application
    /// gets, and 2026.1 logs its own one.
    /// https://github.com/yugabyte/yugabyte-db/blob/v2026.1.2.0/src/postgres/src/backend/utils/error/elog.c
    fn sql_state(logged: &str) -> &str {
        match logged {
            "YB001" | "YB002" | "YB003" => "40001",
            "YB004" => "40P01",
            other => other,
        }
    }

    fn read(record: &LogRecord) -> Option<Self> {
        Self::told_by(record.detail.as_deref()?)
    }

    fn fits(&self, _: &YugabyteLogFailureObservation) -> bool {
        self.is_valid()
    }

    fn redact(&mut self) {
        let Self { transactions } = self;
        public(transactions);
    }

    fn redact_for_sharing(&mut self) {}

    /// Only the session that failed. Nobody knows to which ones the other transactions belonged.
    fn graph(&self, failure: &YugabyteLogFailureObservation) -> Deadlock {
        let participant = |(at, id): (usize, &String)| DeadlockParticipant {
            victim: at == 0,
            numbers: vec![("transaction", id.clone())],
        };
        let participants = self.transactions.iter().enumerate().map(participant).collect();
        let id: Digest = DeadlockIdentity { at: None, participants, locks: Vec::new() }.id();
        let (statement, statement_is_cut) = match &failure.statement {
            DefinitionPayload::Available { text, is_cut, .. } => (Some(text.clone()), *is_cut),
            DefinitionPayload::Unavailable { .. } => (None, false),
        };
        let ended = DeadlockProcess {
            id: self.transactions[0].clone(),
            session: failure.process_id.clone(),
            victim: true,
            statement,
            statement_is_cut,
            login: failure.client.user.clone(),
            host: failure.client.host.clone(),
            application: failure.client.application.clone(),
            database: failure.database.clone(),
            ..DeadlockProcess::default()
        };
        Deadlock::with_id(id, "yugabyte-structured-log", failure.timestamp_utc.clone(), vec![ended], Vec::new())
    }

    fn explanation(&self) -> Message {
        let (ended, others) = (&self.transactions[0], &self.transactions[1..]);
        message!(
            "view.native_failures.yugabyte.deadlock",
            n = others.len(),
            count = MessageValue::Count(others.len() as f64),
            id = ended,
            others = MessageValue::names(others)
        )
    }

    fn limit() -> Option<Message> {
        Some(message!("view.native_failures.yugabyte.limit.others"))
    }
}
