//! The sessions that had the threads of a group when it stood still.
//!
//! MariaDB puts a session into the group whose number is left of its own one modulo `thread_pool_size`. A request that waits
//! in the queue hasn't begun, and its session looks as if it slept. So whoever runs a statement in the group has one of its
//! threads.
use super::MariadbThreadGroup;
use crate::{
    activity::positive_id,
    connection_clients::{why, without_port},
    invalid,
    reads::{MaskedText, NativeEvidenceRow, ReadRow, Shared, Texts},
};
use culprit_model::{
    ClientName, Counter, Error, MeasurementScope, NativeIdentity, Result, StateSourceCoverage,
    derived_diagnosis::DerivedSessionState,
    i18n::{Message, MessageValue},
    message,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    ActivityWaitOwner, DefinitionContentKind,
    derived_diagnosis::{
        participants::DerivedActor,
        responsibility::{SeenSession, SeenStatement, WhenItRan},
    },
};
use serde::{Deserialize, Serialize};
use std::{cmp::Reverse, collections::BTreeSet};
use ts_rs::TS;

pub const SOURCE: &str = "thread-pool-sessions";
/// Only the groups with the longest queues are asked about.
const MOST_GROUPS: usize = 16;
/// Of each group, those that have run their statement the longest.
const MOST_OF_A_GROUP: usize = 3;
pub const MOST: usize = MOST_GROUPS * MOST_OF_A_GROUP;
/// The most that the server may answer.
pub const ANSWER_BYTES: u32 = 256 * 1024;
/// A letter can take four bytes. So all statements together have half of the answer, and the names have room in the rest.
const MOST_LETTERS: usize = ANSWER_BYTES as usize / (8 * MOST);

/// Bind `bound_groups`. Only Performance Schema knows which application a session belongs to. Somebody who hasn't logged in
/// yet runs no statement.
pub fn query(with_application: bool) -> String {
    let (application, attributes) = if with_application {
        (
            "LEFT(a.ATTR_VALUE,255)",
            "LEFT JOIN (SELECT PROCESSLIST_ID, ATTR_VALUE FROM performance_schema.session_connect_attrs
                         WHERE ATTR_NAME='program_name' LIMIT 100000) a ON a.PROCESSLIST_ID=s.ID",
        )
    } else {
        ("NULL", "")
    };
    format!(
        "/* culprit */ SELECT s.group_id, CAST(s.ID AS CHAR) AS session_id, s.USER AS login, {host} AS host, s.DB AS db,
                {application} AS application, s.STATE AS state, s.running_ms, CAST(s.QUERY_ID AS CHAR) AS query_id,
                LEFT(s.INFO,{MOST_LETTERS}) AS sql_text, CHAR_LENGTH(s.INFO)>{MOST_LETTERS} AS is_cut
           FROM (SELECT ID, USER, HOST, DB, STATE, INFO, QUERY_ID, MOD(ID,@@GLOBAL.thread_pool_size) AS group_id,
                        CAST(GREATEST(TIME_MS,0) AS UNSIGNED) AS running_ms,
                        ROW_NUMBER() OVER (PARTITION BY MOD(ID,@@GLOBAL.thread_pool_size) ORDER BY TIME_MS DESC, ID) AS place
                   FROM information_schema.PROCESSLIST
                  WHERE COMMAND NOT IN ('Sleep','Connect','Daemon','Binlog Dump') AND QUERY_ID>0 AND USER<>'system user'
                    AND ID<>CONNECTION_ID()
                    AND MOD(ID,@@GLOBAL.thread_pool_size) IN ({groups})) s
           {attributes}
          WHERE s.place<={MOST_OF_A_GROUP} ORDER BY s.group_id, s.place LIMIT {MOST}",
        host = without_port("s.HOST"),
        groups = ["?"; MOST_GROUPS].join(",")
    )
}

/// The groups whose sessions the read asks for, those with the longest queues first. The rows of a saved read give the same
/// answer, so nobody has to save it.
pub(crate) fn asked(groups: &[MariadbThreadGroup]) -> Vec<u32> {
    let mut stalled: Vec<_> = groups.iter().filter(|group| group.stands_still()).collect();
    stalled.sort_by_key(|group| (Reverse(group.queued), group.group));
    stalled.iter().take(MOST_GROUPS).map(|group| group.group).collect()
}

/// The statement has the same number of places each time, so the last group stands in all that are left.
pub(crate) fn bound_groups(asked: &[u32]) -> Option<[u32; MOST_GROUPS]> {
    let last = *asked.last()?;
    Some(std::array::from_fn(|place| asked.get(place).copied().unwrap_or(last)))
}

/// No session is there twice, and each is of a group that the read has asked about.
pub(crate) fn matches_population(
    groups: &[MariadbThreadGroup],
    sessions: &[ThreadGroupSession],
    coverage: &StateSourceCoverage,
) -> bool {
    let (asked, mut seen) = (asked(groups), BTreeSet::new());
    let is_known = |row: &ThreadGroupSession| row.is_valid() && asked.contains(&row.group);
    coverage.source == SOURCE
        && !asked.is_empty()
        && sessions.len() == coverage.records as usize
        && sessions.iter().all(|row| is_known(row) && seen.insert(&row.seen.session))
}

/// A session that ran a statement in a group that stood still.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GroupSession {
    pub session: String,
    pub login: Option<ClientName>,
    pub host: Option<ClientName>,
    pub application: Option<ClientName>,
    pub database: Option<ClientName>,
    /// What it did, in the server's own word.
    pub state: Option<String>,
    /// For how long it had run its statement.
    pub running_ms: Counter,
    /// The number that the server gave to this one execution.
    pub query: String,
}

/// The same as a row of the read, with the statement. An incident only refers to that text, so it isn't saved twice.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ThreadGroupSession {
    pub group: u32,
    pub seen: GroupSession,
    pub statement: DefinitionPayload,
}

impl ThreadGroupSession {
    /// The statement loses its values here, before anybody keeps it.
    pub fn from_native(row: &impl NativeEvidenceRow) -> Result<Self> {
        let filled = |name| Ok::<_, Error>(row.native_text(name)?.filter(|text| !text.is_empty()));
        let named = |name| Ok::<_, Error>(filled(name)?.map(ClientName::from));
        let text = |name| row.native_text(name)?.ok_or_else(invalid);
        let statement = match row.native_text("sql_text")? {
            Some(sql) => {
                let is_cut = row.unsigned("is_cut")? == Some(1);
                DefinitionPayload::kept_sql_with_grammar(&sql, is_cut, culprit_mysql_portable::PROFILE.grammar())
            }
            None => DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
        };
        let seen = GroupSession {
            session: text("session_id")?,
            login: named("login")?,
            host: named("host")?,
            application: named("application")?,
            database: named("db")?,
            state: filled("state")?,
            running_ms: Counter::new(row.unsigned("running_ms")?.ok_or_else(invalid)?),
            query: text("query_id")?,
        };
        let group = row.unsigned("group_id")?.and_then(|group| group.try_into().ok()).ok_or_else(invalid)?;
        let session = Self { group, seen, statement };
        if session.is_valid() { Ok(session) } else { Err(invalid()) }
    }
}

impl ReadRow for ThreadGroupSession {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Sql,
        at: "statement",
        text: |row| Some(&row.statement),
        mask: |row, grammar| row.statement.redact_for_grammar(grammar),
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        Ok(self.seen.session.clone())
    }

    fn is_valid(&self) -> bool {
        positive_id(&self.seen.session).is_some()
            && positive_id(&self.seen.query).is_some()
            && self.statement.is_valid()
    }
}

impl GroupSession {
    /// The server gives each number only once in its `run`.
    fn seen(&self, run: Option<&str>) -> SeenSession {
        let owner = ActivityWaitOwner::Session { id: self.session.clone(), generation: run.map(Into::into) };
        let statement = SeenStatement {
            identity: NativeIdentity::new(self.query.clone()).qualified("source", "information_schema.PROCESSLIST"),
            ran: WhenItRan::Then,
            row: Some(self.session.clone()),
        };
        SeenSession {
            actor: DerivedActor::WaitOwner(owner),
            client: Some(ActivityClient {
                application: self.application.clone(),
                user: self.login.clone(),
                host: self.host.clone(),
            }),
            state: Some(DerivedSessionState::Running),
            native_state: self.state.clone(),
            database: self.database.as_ref().map(ToString::to_string),
            transaction_age_ms: None,
            statement: Some(statement),
        }
    }
}

/// Who had the threads of the group.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum GroupSessions {
    /// The one that had run its statement the longest is first. Nobody is there if none ran one any more.
    Listed {
        sessions: Vec<GroupSession>,
    },
    /// Other groups had longer queues.
    NotAsked,
    Unseen {
        gap: Option<Box<StateSourceCoverage>>,
    },
}

/// The sessions of one read.
pub(crate) struct Listed<'a> {
    sessions: Vec<&'a ThreadGroupSession>,
    coverage: Option<&'a StateSourceCoverage>,
}

impl<'a> Listed<'a> {
    pub(crate) fn of(
        rows: impl Iterator<Item = &'a ThreadGroupSession>,
        coverage: Option<&'a StateSourceCoverage>,
    ) -> Self {
        let mut sessions: Vec<_> = rows.collect();
        sessions.sort_by_key(|row| (Reverse(row.seen.running_ms), &row.seen.session));
        Self { sessions, coverage }
    }

    /// `asked` has the groups that the read asked about.
    pub(crate) fn in_group(&self, group: u32, asked: &[u32]) -> GroupSessions {
        if !asked.contains(&group) {
            return GroupSessions::NotAsked;
        }
        let its_own = self.sessions.iter().filter(|row| row.group == group);
        let sessions: Vec<_> = its_own.map(|row| row.seen.clone()).take(MOST_OF_A_GROUP).collect();
        if !sessions.is_empty() || self.coverage.is_some_and(StateSourceCoverage::fully_observed) {
            return GroupSessions::Listed { sessions };
        }
        GroupSessions::Unseen { gap: self.coverage.cloned().map(Box::new) }
    }
}

impl GroupSessions {
    /// The one that had run its statement the longest is at place 0.
    pub(super) fn at(&self, place: usize, run: Option<&str>) -> Option<SeenSession> {
        let Self::Listed { sessions } = self else { return None };
        sessions.get(place).map(|one| one.seen(run))
    }

    /// The number of that session.
    pub(super) fn longest(&self) -> Option<&str> {
        let Self::Listed { sessions } = self else { return None };
        sessions.first().map(|one| one.session.as_str())
    }

    pub(super) fn details(&self) -> Vec<Message> {
        match self {
            Self::Listed { sessions } if sessions.is_empty() => {
                vec![message!("incident.mariadb.thread_pool.nobody")]
            }
            Self::Listed { sessions } => {
                let ran = |one: &GroupSession| {
                    message!(
                        "incident.mariadb.thread_pool.ran",
                        session = one.session.clone(),
                        time = MessageValue::Duration(one.running_ms.get() as f64)
                    )
                };
                let why = message!("incident.mariadb.thread_pool.why");
                sessions.iter().map(ran).chain([why]).collect()
            }
            Self::NotAsked => {
                vec![message!(
                    "incident.mariadb.thread_pool.not_asked",
                    groups = MessageValue::Count(MOST_GROUPS as f64)
                )]
            }
            Self::Unseen { gap } => {
                let unseen = message!("incident.mariadb.thread_pool.unseen");
                [unseen].into_iter().chain(gap.as_deref().and_then(why)).collect()
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
