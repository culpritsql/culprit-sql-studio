//! Who holds up the purge of old row versions: the oldest open transaction that keeps a read view.
//!
//! No list of the server shows the views themselves. So a transaction is only named as responsible if it can be nothing
//! else than one with a view, and if it was there for most of the time in which the versions piled up.
use super::lists::{self, InnodbLists, TRANSACTIONS};
use crate::{
    connection_clients::{why, without_port},
    lock_capture::{LATEST_INNODB_STATUS_SQL, status_holder},
    operations::{INNODB_HISTORY_LENGTH, INNODB_PURGE_LIMIT},
    reads::NativeEvidenceRow,
    server_clock,
};
use culprit_model::{
    ClientName, Counter, MeasurementScope, NativeIdentity, Result, StateSourceCoverage, UtcInstant,
    derived_diagnosis::DerivedSessionState,
    i18n::{Message, MessageValue},
    message,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    parse_utc_instant,
    plan::ActivityClient,
};
use culprit_protocol::{
    ActivityWaitOwner,
    derived_diagnosis::{participants::DerivedActor, responsibility::SeenSession},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

pub const SOURCE: &str = "oldest-read-view";
const MOST: usize = 20;

/// Which transactions can keep a view at this moment. REPEATABLE READ and SERIALIZABLE keep theirs until they end, and READ
/// COMMITTED only while a statement runs. READ UNCOMMITTED never makes one.
pub(crate) fn can_keep_one(isolation: &str, command: &str) -> String {
    format!(
        "({isolation} IN ('REPEATABLE READ', 'SERIALIZABLE') OR {isolation} = 'READ COMMITTED' AND {command} <> 'Sleep')"
    )
}

/// The statement for the answer. `Text` reads the server's status text, which has the views of MariaDB. It costs nobody a
/// wait, also while many wait for a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    List { with_application: bool },
    Text,
}

/// Nobody is asked for while the old versions fit the limit that the server is configured with, or if it has none.
///
/// A transaction that has neither changed nor locked a row is only listed because it reads by a view. SERIALIZABLE reads
/// with locks instead. One that has locks or changes can have a view too, and nothing shows whether it has.
pub(crate) fn query(lists: InnodbLists, asked: Asked) -> String {
    let Asked::List { with_application } = asked else { return LATEST_INNODB_STATUS_SQL.into() };
    let exceeded = format!(
        "@@GLOBAL.{INNODB_PURGE_LIMIT}>0 AND (SELECT COUNT FROM information_schema.INNODB_METRICS
            WHERE NAME='{INNODB_HISTORY_LENGTH}')>@@GLOBAL.{INNODB_PURGE_LIMIT}"
    );
    let columns = "trx_id, trx_mysql_thread_id, trx_started, trx_isolation_level, trx_rows_locked, trx_rows_modified";
    let transactions = format!("({} LIMIT 100000) t", lists.select(columns, TRANSACTIONS, Some(&exceeded)));
    let (from, only) = lists.told(
        &transactions,
        "t.trx_id",
        &format!(
            "t.trx_mysql_thread_id NOT IN (0, CONNECTION_ID()) AND {}",
            can_keep_one("t.trx_isolation_level", "p.COMMAND")
        ),
    );
    let (application, attributes) = if with_application {
        (
            "LEFT(a.ATTR_VALUE,255)",
            "LEFT JOIN (SELECT PROCESSLIST_ID, ATTR_VALUE FROM performance_schema.session_connect_attrs
                       WHERE ATTR_NAME='program_name' LIMIT 100000) a ON a.PROCESSLIST_ID=t.trx_mysql_thread_id",
        )
    } else {
        ("NULL", "")
    };
    format!(
        "/* culprit */ SELECT t.trx_id AS id, CAST(t.trx_mysql_thread_id AS CHAR) AS session_id,
            t.trx_isolation_level<>'SERIALIZABLE' AND t.trx_rows_locked=0 AND t.trx_rows_modified=0 AS surely,
            IF(t.trx_isolation_level='READ COMMITTED',GREATEST(p.TIME,0),{age}) AS seconds,
            p.COMMAND='Sleep' AS idle, p.USER AS login, {host} AS host, p.DB AS db, {application} AS application{waiting}
         FROM {from}
         LEFT JOIN (SELECT ID, USER, HOST, DB, COMMAND, TIME FROM information_schema.PROCESSLIST LIMIT 100000) p
                ON p.ID=t.trx_mysql_thread_id
         {attributes}
         WHERE ({only}) AND {exceeded}
         ORDER BY surely DESC, seconds DESC, t.trx_mysql_thread_id LIMIT {MOST}",
        age = server_clock::age("SECOND", "t.trx_started"),
        host = without_port("p.HOST"),
        waiting = lists.waiting_column()
    )
}

/// What a row of either answer says.
pub(crate) enum Answer {
    Holder(Box<NativeCounterSet>),
    /// The status text has no view.
    Nobody,
    /// So many wait for a row that the server did without its list.
    LeftOut,
}

pub(crate) fn answer(row: &impl NativeEvidenceRow, asked: Asked) -> Result<Answer> {
    let mut properties = BTreeMap::new();
    let (session, seconds) = match asked {
        Asked::Text => {
            let text = row.native_text("status")?.ok_or_else(crate::invalid)?;
            let Some(view) = status_holder::oldest_view(&text) else { return Ok(Answer::Nobody) };
            properties.insert("surely".into(), "1".into());
            (view.session.to_string(), Some(view.age_seconds))
        }
        Asked::List { .. } => {
            if lists::was_read(row, "id").is_err() {
                return Ok(Answer::LeftOut);
            }
            for name in ["surely", "idle"] {
                if let Some(answer) = row.unsigned(name)? {
                    properties.insert(name.into(), answer.to_string());
                }
            }
            for name in ["login", "host", "db", "application"] {
                if let Some(named) = row.native_text(name)?.filter(|named| !named.is_empty()) {
                    properties.insert(name.into(), ClientName::from(named).into());
                }
            }
            (row.native_text("session_id")?.ok_or_else(crate::invalid)?, row.unsigned("seconds")?)
        }
    };
    let scope = MeasurementScope::Server;
    // A row needs a number, also if the age isn't known.
    let known =
        NativeCounterSample::gauge("seconds", seconds.unwrap_or(0), CounterUnit::Seconds, scope, SOURCE, "seconds");
    if seconds.is_none() {
        properties.insert("age_unknown".into(), "1".into());
    }
    // Building an index gives a session a second transaction.
    let mut identity = NativeIdentity::new(session);
    if let Asked::List { .. } = asked {
        identity = identity.qualified("transaction", row.native_text("id")?.ok_or_else(crate::invalid)?);
    }
    let set =
        NativeCounterSet { identity, scope, counters: vec![known], ratios: vec![], ratio_gaps: vec![], properties };
    if set.is_valid() { Ok(Answer::Holder(Box::new(set))) } else { Err(crate::invalid()) }
}

/// An open transaction that keeps old row versions, or can keep them.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReadViewHolder {
    pub session: String,
    pub login: Option<ClientName>,
    pub host: Option<ClientName>,
    pub application: Option<ClientName>,
    pub database: Option<ClientName>,
    /// Since when it's open. `None` if the server's clock leaves it open.
    pub since: Option<String>,
    /// When the server listed it.
    pub at: String,
    /// Whether it ran no statement then.
    pub idle: Option<bool>,
    /// Whether it surely has a view. If it has changed or locked rows, nothing shows that.
    pub surely: bool,
}

/// Whoever held up the purge when the old versions exceeded the limit.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum PurgeHolder {
    /// It has a view, and it had that for most of the time between the two reads.
    Holds { holder: Box<ReadViewHolder> },
    /// The oldest that can have one.
    CanHold { holder: Box<ReadViewHolder> },
    /// No open transaction could have a view.
    Nobody,
    /// `None` if the read didn't ask for them.
    Unseen { gap: Option<Box<StateSourceCoverage>> },
}

fn millis(at: &str) -> Option<i128> {
    parse_utc_instant(at).ok().map(|at| at.timestamp_millis().into())
}

impl ReadViewHolder {
    /// More than half of the time between the two reads. Whoever came later can't have kept most of the new versions.
    fn covers_most(&self, from: &str, until: &str) -> bool {
        let since = self.since.as_deref().and_then(millis);
        since.zip(millis(from)).zip(millis(until)).is_some_and(|((since, from), until)| 2 * since < from + until)
    }

    fn age_ms(&self) -> Option<Counter> {
        let since = self.since.as_deref().and_then(millis)?;
        u64::try_from(millis(&self.at)? - since).ok().map(Counter::new)
    }

    fn opened(&self) -> Message {
        let session = self.session.clone();
        match &self.since {
            Some(since) => message!(
                "incident.innodb.purge.open_since",
                session = session,
                since = MessageValue::Timestamp(since.clone())
            ),
            None => message!("incident.innodb.purge.open", session = session),
        }
    }

    /// Everything about whoever isn't surely the one, because no other part of a report shows it.
    fn details(&self) -> Vec<Message> {
        let mut said = vec![self.opened()];
        said.extend(self.login.as_ref().map(|login| match &self.host {
            Some(host) => message!("incident.innodb.purge.login", login = login.to_string(), host = host.to_string()),
            None => message!("incident.innodb.purge.login_only", login = login.to_string()),
        }));
        let application = self.application.as_ref();
        said.extend(
            application.map(|name| message!("incident.innodb.purge.application", application = name.to_string())),
        );
        let database = self.database.as_ref();
        said.extend(database.map(|name| message!("incident.innodb.purge.database", database = name.to_string())));
        said.extend(self.idle.map(|idle| match idle {
            true => message!("incident.innodb.purge.idle"),
            false => message!("incident.innodb.purge.running"),
        }));
        said
    }
}

impl PurgeHolder {
    pub fn details(&self) -> Vec<Message> {
        match self {
            Self::Holds { holder } => vec![holder.opened()],
            Self::CanHold { holder } => {
                let doubt = match (holder.surely, &holder.since) {
                    (false, _) => message!("incident.innodb.purge.unproven"),
                    (true, Some(_)) => message!("incident.innodb.purge.too_young"),
                    (true, None) => message!("incident.innodb.purge.age_unknown"),
                };
                holder.details().into_iter().chain([doubt]).collect()
            }
            Self::Nobody => vec![message!("incident.innodb.purge.nobody")],
            Self::Unseen { gap } => {
                let unseen = message!("incident.innodb.purge.unseen");
                [unseen].into_iter().chain(gap.as_deref().and_then(why_not_listed)).collect()
            }
        }
    }

    /// The session that surely keeps the old versions. `run` names the run of the server, which gives each number only
    /// once in it.
    pub fn seen_session(&self, run: &str) -> Option<SeenSession> {
        let Self::Holds { holder } = self else { return None };
        let owner = ActivityWaitOwner::Session { id: holder.session.clone(), generation: Some(run.into()) };
        Some(SeenSession {
            actor: DerivedActor::WaitOwner(owner),
            client: Some(ActivityClient {
                application: holder.application.clone(),
                user: holder.login.clone(),
                host: holder.host.clone(),
            }),
            state: holder.idle.map(|is_idle| match is_idle {
                true => DerivedSessionState::IdleInTransaction,
                false => DerivedSessionState::Running,
            }),
            native_state: None,
            database: holder.database.as_ref().map(|name| name.to_string()),
            transaction_age_ms: holder.age_ms(),
            statement: None,
        })
    }

    /// The session whose transaction a reader can end.
    pub fn session(&self) -> Option<&str> {
        if let Self::Holds { holder } = self { Some(&holder.session) } else { None }
    }
}

/// The only answer that this source refuses without an error of the server is the list that would hold up everybody.
fn why_not_listed(coverage: &StateSourceCoverage) -> Option<Message> {
    if coverage.error_code == Some(lists::left_out().code) {
        return Some(lists::left_out().message_source());
    }
    why(coverage)
}

/// The transactions of one capture.
#[derive(Clone, Debug, Default)]
pub(crate) struct HolderRows {
    listed: Vec<ReadViewHolder>,
    coverage: Option<Box<StateSourceCoverage>>,
}

impl HolderRows {
    pub(crate) fn of(coverage: Option<&StateSourceCoverage>) -> Self {
        Self { listed: vec![], coverage: coverage.cloned().map(Box::new) }
    }

    pub(crate) fn record(&mut self, at: &str, set: &NativeCounterSet) -> Result<()> {
        let is = |name| set.properties.get(name).map(|answer| answer != "0");
        let named = |name| set.properties.get(name).map(ClientName::from);
        let seconds = set.counters.iter().find(|sample| sample.key == "seconds" && sample.native_object == SOURCE);
        let seconds = seconds.and_then(|sample| sample.value.integer()).ok_or_else(crate::invalid)?;
        let since = |seconds: u64| {
            let millis = parse_utc_instant(at).ok()?.timestamp_millis();
            let since = millis.checked_sub(i64::try_from(seconds).ok()?.checked_mul(1_000)?)?;
            Some(UtcInstant::from_millis(since).ok()?.into_string())
        };
        self.listed.push(ReadViewHolder {
            session: set.identity.id.clone(),
            login: named("login"),
            host: named("host"),
            application: named("application"),
            database: named("db"),
            since: if is("age_unknown").is_some() { None } else { since(seconds) },
            at: at.into(),
            idle: is("idle"),
            surely: is("surely") == Some(true),
        });
        Ok(())
    }

    /// Who of them kept the versions that came between the two reads.
    pub(crate) fn between(&self, from: &str, until: &str) -> PurgeHolder {
        let oldest = |these: &mut dyn Iterator<Item = &ReadViewHolder>| {
            these.min_by_key(|one| (one.since.is_none(), one.since.clone())).cloned().map(Box::new)
        };
        let mut sure = self.listed.iter().filter(|one| one.surely && one.covers_most(from, until));
        if let Some(holder) = oldest(&mut sure) {
            return PurgeHolder::Holds { holder };
        }
        if let Some(holder) = oldest(&mut self.listed.iter()) {
            return PurgeHolder::CanHold { holder };
        }
        let was_read = self.coverage.as_ref().is_some_and(|coverage| coverage.fully_observed());
        if was_read { PurgeHolder::Nobody } else { PurgeHolder::Unseen { gap: self.coverage.clone() } }
    }
}

#[cfg(test)]
pub(crate) mod tests;
