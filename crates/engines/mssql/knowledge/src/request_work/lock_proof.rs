//! Whether the current statement of a request, or the last request of an idle session, took the lock that others wait
//! for.
//!
//! SQL Server names the session that blocks, and nothing names the statement that took the lock. A transaction can have
//! taken it many statements ago. But a statement outside BEGIN TRANSACTION gets a transaction of its own, which ends
//! with it. So a lock of that transaction is this statement's, unless a trigger or a procedure runs inside another
//! statement. The conditions in [`Look::taker`] come from planted cases on SQL Server 2022 and 2025, and each
//! case that must not count as a proof is a test.
//!
//! The list of locks shows whose lock it is. Without it, the session can also hold the lock through an open cursor.
use super::{decode_statement_identity, mssql_module_of_handle};
use crate::activity::locks::MssqlObjectLockMode;
use crate::row::{
    NativeRow, boolean, integer, invalid_data, only, optional_boolean, optional_integer, optional_text, text,
};
use crate::session::{ReadError, SqlServerSession, missing_reason};
use crate::sql_parameter::SqlParameter;
use culprit_model::{ActivityKey, NativeIdentity, Result, time::canonical_time};
use culprit_protocol::{CollectionStop, activity::MissingReason};
use serde::Deserialize;
use std::collections::BTreeSet;

mod sql;
#[cfg(test)]
pub(crate) mod tests;

/// One read asks about this many heads.
pub const MAX_LOCK_HEADS: usize = 12;
/// SQL Server lists all locks of the server for each read of them. This many cost about 0.3 seconds of CPU.
pub const MAX_LISTED_LOCKS: u64 = 250_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockTakers {
    /// One answer for each head, in the same order.
    pub takers: Vec<LockTaker>,
    /// The lock of each head that is in the way of the one that the waiting request asked for, if SQL Server listed it.
    pub held: Vec<Option<MssqlObjectLockMode>>,
    pub list: LockList,
    /// When SQL Server gave these answers, by its own clock. `None` if it gave none.
    pub read_at: Option<String>,
    /// Why there is no answer for any of them.
    pub failed: Option<MissingReason>,
}

impl LockTakers {
    pub fn unread(heads: usize, reason: UnknownTaker) -> Self {
        let takers = vec![LockTaker::Unknown(reason); heads];
        Self { takers, held: vec![None; heads], list: LockList::Unknown, read_at: None, failed: None }
    }
}

/// Whether SQL Server gave the list of its locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockList {
    Read,
    /// The login lacks the right that [`missing_right`](crate::activity::reads::visibility::missing_right) names.
    Refused,
    /// The server holds more locks than Culprit lists.
    TooLong {
        held: u64,
    },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockTaker {
    /// The statement that the poll saw took the lock, and still ran when this was read.
    CurrentStatement(ShownBy),
    /// Everything says that it did, but the login can't see whether an open cursor of the session holds the lock.
    ProbablyCurrentStatement,
    /// The session is idle, and its transaction began in its last request. One of the statements of that request took
    /// the lock.
    LastRequest(ShownBy),
    Unknown(UnknownTaker),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShownBy {
    /// Every lock of the session on the resource belongs to the statement's transaction.
    Locks,
    /// The session has nothing but the statement's transaction that can hold a lock.
    Transaction,
}

/// Why nobody can say which statement took a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnknownTaker {
    /// SQL Server shows locks and transactions of other sessions only with a right that the login lacks.
    RightMissing,
    /// More heads were waiting than one read asks about.
    NotAsked,
    ReadFailed(CollectionStop),
    /// The poll saw the request between two statements.
    NoStatement,
    /// The statement ended, or the idle session began another request, before the locks were read.
    MovedOn,
    /// The session holds nothing that is in the way of the lock that the waiting request asked for.
    NoConflictingLock,
    /// No request waits for the head any more.
    WaitEnded,
    /// An open cursor keeps its locks after the statement that fetched the row.
    HeldByCursor,
    /// The session has an open cursor, which can hold the lock.
    OpenCursor,
    /// sp_getapplock, or a lock on the database itself. It belongs to the session, not to a statement.
    HeldBySession,
    /// An earlier statement of the same transaction can have taken it.
    OpenTransaction,
    /// The statement runs inside another one, for example in a trigger, and that one can have taken it.
    InsideAnotherStatement,
    /// SQL Server doesn't show this login how the request was started, so another statement can run around this one.
    StartNotShown,
    /// SQL Server didn't say enough about the transaction or the procedure.
    Unclear,
    /// Nobody has tried what SQL Server shows in this case.
    NotTried(NotTried),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTried {
    LockedResource,
    LockMode,
    SeveralRequests,
    DistributedTransaction,
    ClrCode,
    CompiledToNativeCode,
    ServiceBroker,
}

/// A session that blocks others and waits for nobody, and the lock that one of them asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockHead {
    session: i16,
    login: String,
    transaction: i64,
    seen: Seen,
    wanted: WantedLock,
}

/// What the session did when the poll saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Running { request: i32, statement: NativeIdentity },
    Idle { last_started: String },
}

impl LockHead {
    /// The wait type and the resource are those of a request that itself names this session as its blocker. A request
    /// further down the chain can wait for a lock that somebody between the two has asked for.
    pub fn new(
        key: &ActivityKey,
        statement: Option<&NativeIdentity>,
        transaction: &str,
        wait_type: &str,
        wait_resource: &str,
    ) -> Result<Self, UnknownTaker> {
        let wanted = WantedLock::read(wait_type, wait_resource)?;
        let request = key.request.as_ref().ok_or(UnknownTaker::NoStatement)?;
        let statement = statement.ok_or(UnknownTaker::NoStatement)?;
        decode_statement_identity(statement).ok_or(UnknownTaker::Unclear)?;
        let request = request.id.parse().map_err(|_| UnknownTaker::Unclear)?;
        Self::seen(key, Seen::Running { request, statement: statement.clone() }, transaction, wanted)
    }

    /// The same for a session without a request. `last_started` is its last_request_start_time.
    pub fn idle(
        key: &ActivityKey,
        last_started: &str,
        transaction: &str,
        wait_type: &str,
        wait_resource: &str,
    ) -> Result<Self, UnknownTaker> {
        let wanted = WantedLock::read(wait_type, wait_resource)?;
        let last_started = crate::sql_time::native_time(last_started).map_err(|_| UnknownTaker::Unclear)?;
        Self::seen(key, Seen::Idle { last_started }, transaction, wanted)
    }

    fn seen(key: &ActivityKey, seen: Seen, transaction: &str, wanted: WantedLock) -> Result<Self, UnknownTaker> {
        Ok(Self {
            session: key.session.id.parse().map_err(|_| UnknownTaker::Unclear)?,
            login: crate::sql_time::native_time(&key.session.generation).map_err(|_| UnknownTaker::Unclear)?,
            transaction: transaction.parse().map_err(|_| UnknownTaker::Unclear)?,
            seen,
            wanted,
        })
    }

    fn selector(&self, ordinal: usize) -> Result<String> {
        let mut xml = format!(
            "<head ordinal=\"{ordinal}\" session=\"{}\" login=\"{}\" transaction=\"{}\"",
            self.session, self.login, self.transaction
        );
        match &self.seen {
            Seen::Running { request, statement } => {
                let statement = decode_statement_identity(statement).ok_or_else(invalid_data)?;
                xml.push_str(&format!(
                    " request=\"{request}\" handle=\"{}\" begin=\"{}\" end=\"{}\"",
                    statement.handle, statement.start, statement.end
                ));
                if let Some((database, object)) = mssql_module_of_handle(statement.handle) {
                    xml.push_str(&format!(" module_database=\"{database}\" module=\"{object}\""));
                }
            }
            Seen::Idle { last_started } => xml.push_str(&format!(" last_started=\"{last_started}\"")),
        }
        xml.push_str(&self.wanted.attributes());
        xml.push_str("/>");
        Ok(xml)
    }
}

/// The lock that a request waits for, named as sys.dm_tran_locks names it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WantedLock {
    mode: MssqlObjectLockMode,
    kind: &'static str,
    database: i64,
    entity: Option<i64>,
    partition: Option<i64>,
    description: String,
    /// Both as sys.dm_exec_requests has them.
    wait_type: String,
    resource: String,
}

impl WantedLock {
    fn read(wait_type: &str, resource: &str) -> Result<Self, UnknownTaker> {
        let mode = MssqlObjectLockMode::of_wait(wait_type).ok_or(UnknownTaker::NotTried(NotTried::LockMode))?;
        let (kind, rest) = resource.trim().split_once(": ").ok_or(UnknownTaker::Unclear)?;
        if kind == "APPLICATION" {
            return Err(UnknownTaker::HeldBySession);
        }
        // These are the characters of the resources below. None of them needs an escape in XML.
        if !rest.bytes().all(|byte| byte.is_ascii_alphanumeric() || b" :()".contains(&byte)) {
            return Err(UnknownTaker::NotTried(NotTried::LockedResource));
        }
        let mut lock = Self {
            mode,
            kind: "",
            database: 0,
            entity: None,
            partition: None,
            description: String::new(),
            wait_type: wait_type.to_owned(),
            resource: resource.trim().to_owned(),
        };
        lock.name(kind, rest).ok_or(UnknownTaker::NotTried(NotTried::LockedResource))?;
        Ok(lock)
    }

    fn name(&mut self, kind: &str, rest: &str) -> Option<()> {
        match kind {
            "KEY" => {
                let (ids, hash) = rest.split_once(' ')?;
                let hex = hash.strip_prefix('(')?.strip_suffix(')')?;
                let [database, entity] = numbers(ids)?;
                if hex.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return None;
                }
                (self.kind, self.database, self.entity) = ("KEY", database, Some(entity));
                self.description = hash.into();
            }
            "RID" => {
                let [database, file, page, slot] = numbers(rest)?;
                (self.kind, self.database) = ("RID", database);
                self.description = format!("{file}:{page}:{slot}");
            }
            "PAGE" => {
                let [database, file, page] = numbers(rest)?;
                (self.kind, self.database) = ("PAGE", database);
                self.description = format!("{file}:{page}");
            }
            "OBJECT" => {
                let [database, object, partition] = numbers(rest)?;
                (self.kind, self.database) = ("OBJECT", database);
                (self.entity, self.partition) = (Some(object), Some(partition));
            }
            // With optimized locking, a request waits for the end of the transaction that changed the row. The row
            // follows behind it.
            "XACT" => {
                let transaction = rest.split(' ').next()?;
                let [database, ..] = numbers::<3>(transaction)?;
                (self.kind, self.database) = ("XACT", database);
                self.description = format!("XACT: {transaction}");
            }
            _ => return None,
        }
        Some(())
    }

    fn attributes(&self) -> String {
        let number = |name, value: Option<i64>| value.map_or(String::new(), |value| format!(" {name}=\"{value}\""));
        format!(
            " kind=\"{}\" database=\"{}\"{}{} description=\"{}\" wait_type=\"{}\" waits_for=\"{}\"",
            self.kind,
            self.database,
            number("entity", self.entity),
            number("partition", self.partition),
            self.description,
            self.wait_type,
            self.resource
        )
    }
}

fn numbers<const COUNT: usize>(text: &str) -> Option<[i64; COUNT]> {
    let numbers = text.split(':').map(|number| number.parse().ok().filter(|number| *number >= 0));
    numbers.collect::<Option<Vec<i64>>>()?.try_into().ok()
}

/// Ask once for all heads. An error ends the whole question.
pub async fn lock_takers<R: SqlServerSession>(reader: &mut R, heads: &[LockHead]) -> Result<LockTakers> {
    let mut found = LockTakers::unread(heads.len(), UnknownTaker::NotAsked);
    let mut sessions = BTreeSet::new();
    let asked = (0..heads.len()).filter(|index| sessions.insert(heads[*index].session)).take(MAX_LOCK_HEADS);
    let asked = asked.collect::<Vec<_>>();
    if asked.is_empty() {
        return Ok(found);
    }
    let selectors = asked.iter().map(|index| heads[*index].selector(*index)).collect::<Result<String>>()?;
    let parameters = vec![
        SqlParameter::Text(format!("<heads>{selectors}</heads>")),
        SqlParameter::Integer(i64::try_from(MAX_LISTED_LOCKS).map_err(|_| invalid_data())?),
    ];
    let rows = match reader.query(&sql::query(), parameters, asked.len() + 1).await.map_err(ReadError::into_error) {
        Ok(rows) => rows,
        Err(error) => {
            let stop = CollectionStop::from_error(&error);
            let failed = missing_reason(error)?;
            let reason =
                if failed.lacks_a_right() { UnknownTaker::RightMissing } else { UnknownTaker::ReadFailed(stop) };
            found.failed = Some(failed);
            asked.iter().for_each(|index| found.takers[*index] = LockTaker::Unknown(reason.clone()));
            return Ok(found);
        }
    };
    for index in asked {
        let of_head = |row: &&NativeRow| integer(row, "ordinal").is_ok_and(|ordinal| ordinal == index as i64);
        let rows = rows.iter().filter(of_head).cloned().collect::<Vec<_>>();
        found.takers[index] = match only(&rows).and_then(Look::read) {
            Ok(look) => {
                found.list = look.list;
                found.held[index] = look.in_the_way(&heads[index]);
                let taker = look.taker(&heads[index]).unwrap_or_else(LockTaker::Unknown);
                found.read_at = Some(look.at);
                taker
            }
            Err(_) => LockTaker::Unknown(UnknownTaker::ReadFailed(CollectionStop::InvalidPage)),
        };
    }
    Ok(found)
}

/// A lock of the head on the resource that the waiting request asked for.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Held {
    mode: String,
    status: String,
    owner: String,
    owner_id: Option<String>,
}

/// What became of the question how a request was started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Started {
    Shown,
    Refused,
    /// Azure SQL Database shows it only to the owner of the database.
    NotAsked,
}

/// What one read saw of a head. A column that SQL Server left empty stays `None`.
struct Look {
    at: String,
    list: LockList,
    /// The login sees what belongs to other sessions.
    all_visible: bool,
    clr_enabled: Option<i64>,
    started: Started,
    /// Azure SQL Database has no Service Broker.
    has_service_broker: bool,
    still_runs: bool,
    still_idle: bool,
    /// The request that waited still does, and names the head itself.
    named_as_blocker: bool,
    command: Option<String>,
    nest_level: Option<i64>,
    requests: Option<i64>,
    transaction_name: Option<String>,
    transaction_type: Option<i64>,
    opened_by_user: Option<bool>,
    enlisted: Option<bool>,
    bound: Option<bool>,
    module_type: Option<String>,
    native: Option<bool>,
    event_type: Option<String>,
    sent_as_such: Option<bool>,
    /// Somebody else than SQL Server gave names to the parameters of the text. Only read on the second level.
    named_parameters: Option<bool>,
    connections: Option<i64>,
    /// The transaction began later than the last request of the idle session.
    began_in_last_request: Option<bool>,
    cursors: Option<i64>,
    locks: Vec<Held>,
}

/// sys.dm_tran_active_transactions.transaction_type of a transaction that has changed nothing.
const READ_ONLY: i64 = 2;

impl Look {
    fn read(row: &NativeRow) -> Result<Self> {
        let locks = optional_text(row, "locks")?;
        let held = optional_integer(row, "locks_held")?.and_then(|held| u64::try_from(held).ok());
        Ok(Self {
            at: canonical_time(&text(row, "read_at")?)?,
            list: match (text(row, "list")?.as_str(), held) {
                ("read", _) => LockList::Read,
                ("refused", _) => LockList::Refused,
                ("too-long", Some(held)) => LockList::TooLong { held },
                ("unknown", _) => LockList::Unknown,
                _ => return Err(invalid_data()),
            },
            all_visible: boolean(row, "all_visible")?,
            clr_enabled: optional_integer(row, "clr_enabled")?,
            started: match text(row, "started")?.as_str() {
                "shown" => Started::Shown,
                "refused" => Started::Refused,
                "not-asked" => Started::NotAsked,
                _ => return Err(invalid_data()),
            },
            has_service_broker: boolean(row, "has_service_broker")?,
            still_runs: boolean(row, "still_runs")?,
            still_idle: boolean(row, "still_idle")?,
            named_as_blocker: boolean(row, "named_as_blocker")?,
            command: optional_text(row, "command")?,
            nest_level: optional_integer(row, "nest_level")?,
            requests: optional_integer(row, "requests")?,
            transaction_name: optional_text(row, "transaction_name")?,
            transaction_type: optional_integer(row, "transaction_type")?,
            opened_by_user: optional_boolean(row, "opened_by_user")?,
            enlisted: optional_boolean(row, "enlisted")?,
            bound: optional_boolean(row, "bound")?,
            module_type: optional_text(row, "module_type")?,
            native: optional_boolean(row, "native")?,
            event_type: optional_text(row, "event_type")?,
            sent_as_such: optional_boolean(row, "sent_as_such")?,
            named_parameters: optional_boolean(row, "named_parameters")?,
            connections: optional_integer(row, "connections")?,
            began_in_last_request: optional_boolean(row, "began_in_last_request")?,
            cursors: optional_integer(row, "cursors")?,
            locks: locks.map_or(Ok(vec![]), |text| serde_json::from_str(&text).map_err(|_| invalid_data()))?,
        })
    }

    fn taker(&self, head: &LockHead) -> Result<LockTaker, UnknownTaker> {
        let there = match head.seen {
            Seen::Running { .. } => self.still_runs && self.command.is_some(),
            Seen::Idle { .. } => self.still_idle,
        };
        if !there {
            return Err(UnknownTaker::MovedOn);
        }
        let listed = self.list == LockList::Read;
        if listed {
            self.lock(head)?;
        }
        let taker = match &head.seen {
            Seen::Running { statement, .. } => {
                self.transaction()?;
                self.frame(statement)?;
                LockTaker::CurrentStatement
            }
            Seen::Idle { .. } => {
                self.last_request()?;
                LockTaker::LastRequest
            }
        };
        if listed {
            return Ok(taker(ShownBy::Locks));
        }
        if !self.named_as_blocker {
            return Err(UnknownTaker::WaitEnded);
        }
        match (self.cursors, &head.seen) {
            (Some(1..), _) => Err(UnknownTaker::OpenCursor),
            (Some(0), _) if self.all_visible => Ok(taker(ShownBy::Transaction)),
            (_, Seen::Running { .. }) => Ok(LockTaker::ProbablyCurrentStatement),
            (_, Seen::Idle { .. }) => Err(self.missing(UnknownTaker::Unclear)),
        }
    }

    /// A row that is missing says something only to a login that sees the rows of other sessions.
    fn missing(&self, reason: UnknownTaker) -> UnknownTaker {
        if self.all_visible { reason } else { UnknownTaker::RightMissing }
    }

    /// All of the session's locks on the resource belong to the transaction, and one of them is in the way.
    fn lock(&self, head: &LockHead) -> Result<(), UnknownTaker> {
        let mut in_the_way = Some(false);
        for lock in &self.locks {
            match lock.owner.as_str() {
                "TRANSACTION" if lock.owner_id.as_deref() == Some(head.transaction.to_string().as_str()) => {}
                "TRANSACTION" => return Err(UnknownTaker::OpenTransaction),
                "CURSOR" => return Err(UnknownTaker::HeldByCursor),
                "SESSION" => return Err(UnknownTaker::HeldBySession),
                _ => return Err(UnknownTaker::Unclear),
            }
            if lock.status != "GRANT" {
                return Err(UnknownTaker::Unclear);
            }
            let conflicts = head.wanted.mode.conflicts_with(&MssqlObjectLockMode::from_native(&lock.mode));
            if in_the_way != Some(true) && conflicts != Some(false) {
                in_the_way = conflicts;
            }
        }
        match in_the_way {
            Some(true) => Ok(()),
            Some(false) => Err(self.missing(UnknownTaker::NoConflictingLock)),
            None => Err(UnknownTaker::NotTried(NotTried::LockMode)),
        }
    }

    /// Which statement took it doesn't matter here. It is the lock of the transaction that the poll saw. A session that
    /// changes the object itself also has weaker locks on it, so its strongest one counts.
    fn in_the_way(&self, head: &LockHead) -> Option<MssqlObjectLockMode> {
        let transaction = head.transaction.to_string();
        let granted = |lock: &&Held| lock.status == "GRANT" && lock.owner_id.as_deref() == Some(transaction.as_str());
        let modes = self.locks.iter().filter(granted).map(|lock| MssqlObjectLockMode::from_native(&lock.mode));
        let conflicting = modes.filter(|mode| head.wanted.mode.conflicts_with(mode) == Some(true));
        conflicting.min_by_key(|mode| *mode != MssqlObjectLockMode::SchemaModification)
    }

    /// The whole transaction of an idle session happened in its last request.
    fn last_request(&self) -> Result<(), UnknownTaker> {
        // With several result sets at once, another request can have done it after the last one began.
        if self.connections.is_some_and(|connections| connections > 1) {
            return Err(UnknownTaker::NotTried(NotTried::SeveralRequests));
        }
        self.alone()?;
        match (self.connections, self.opened_by_user, self.began_in_last_request) {
            (Some(1), Some(_), Some(true)) => Ok(()),
            (Some(1), Some(_), Some(false)) => Err(UnknownTaker::OpenTransaction),
            _ => Err(self.missing(UnknownTaker::Unclear)),
        }
    }

    /// No other session and no other server works in the transaction.
    fn alone(&self) -> Result<(), UnknownTaker> {
        let shared = self.enlisted == Some(true) || self.bound == Some(true);
        if shared { Err(UnknownTaker::NotTried(NotTried::DistributedTransaction)) } else { Ok(()) }
    }

    /// The transaction began with one statement and ends with it, and that is the current one.
    fn transaction(&self) -> Result<(), UnknownTaker> {
        match self.requests {
            Some(1) => {}
            Some(_) => return Err(UnknownTaker::NotTried(NotTried::SeveralRequests)),
            None => return Err(self.missing(UnknownTaker::Unclear)),
        }
        // Service Broker starts procedures by itself, and nobody has sent them.
        if self.has_service_broker {
            if self.started != Started::Shown {
                return Err(UnknownTaker::RightMissing);
            }
            if self.event_type.as_deref().is_none_or(|event| event == "No Event") {
                return Err(self.missing(UnknownTaker::NotTried(NotTried::ServiceBroker)));
            }
        }
        self.alone()?;
        match self.opened_by_user {
            Some(true) => return Err(UnknownTaker::OpenTransaction),
            Some(false) => {}
            // SQL Server doesn't always list the session's own transaction while it has only read.
            None if self.transaction_type == Some(READ_ONLY) => {}
            None => return Err(self.missing(UnknownTaker::Unclear)),
        }
        // SQL Server names such a transaction after the statement that began it.
        match (&self.transaction_name, &self.command) {
            (Some(name), Some(command)) if name == command => Ok(()),
            (Some(_), Some(_)) => Err(UnknownTaker::InsideAnotherStatement),
            _ => Err(self.missing(UnknownTaker::Unclear)),
        }
    }

    /// No other statement runs around the current one. An UPDATE that a trigger runs has the same transaction and, for
    /// another UPDATE, the same name.
    fn frame(&self, statement: &NativeIdentity) -> Result<(), UnknownTaker> {
        let level = self.nest_level.ok_or(UnknownTaker::Unclear)?;
        let statement = decode_statement_identity(statement).ok_or(UnknownTaker::Unclear)?;
        let sent_as_such = self.sent_as_such == Some(true);
        // A trigger is the first level at least, sp_executesql in it the second and its text the third. So such a text on
        // the second level has no statement around it.
        let named_parameters = self.named_parameters == Some(true);
        // Without names, it can also be what a trigger runs with EXEC.
        let start_not_shown = level == 2 && !named_parameters && self.started != Started::Shown;
        if mssql_module_of_handle(statement.handle).is_some() {
            match (self.module_type.as_deref(), self.native) {
                (Some("P"), Some(false)) => {}
                (Some("P"), Some(true)) => return Err(UnknownTaker::NotTried(NotTried::CompiledToNativeCode)),
                (Some("P") | None, _) => return Err(UnknownTaker::Unclear),
                (Some(_), _) => return Err(UnknownTaker::InsideAnotherStatement),
            }
        } else if level > 0 && !sent_as_such && !start_not_shown && self.clr_enabled == Some(1) {
            return Err(UnknownTaker::NotTried(NotTried::ClrCode));
        }
        // A trigger adds a level, and so does what it calls. A call from the client is the first level, and
        // sp_executesql takes one for itself and one for its text.
        let called = self.event_type.as_deref() == Some("RPC Event");
        let direct = level <= 1 || level == 2 && (called || sent_as_such || named_parameters);
        match direct {
            true => Ok(()),
            false if start_not_shown => Err(UnknownTaker::StartNotShown),
            false => Err(UnknownTaker::InsideAnotherStatement),
        }
    }
}
