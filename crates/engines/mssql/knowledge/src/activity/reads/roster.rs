//! Who is on the server, as the first of the two statements of a poll sees it.
//!
//! The first statement goes once through each view and returns short lists: this roster. Culprit picks the sessions that
//! matter most from it, and the second statement looks up only their details. Neither needs workspace memory, so a poll
//! also gets its answer while other queries wait for that memory.
use super::idle_connections::{self, IdleConnections};
use super::transactions::{self, OpenTransactions};
use super::{IdentityDetail, query_memory, text_list};
use crate::activity::session_context::{MssqlIdleSessionConnection, MssqlSessionContext, MssqlSessionTransaction};
use crate::activity::waits::{is_execution_grant_wait, is_lock_wait_type};
use crate::row::{NativeRow, boolean, integer, invalid_data, text};
use crate::sql_time::native_time;
use culprit_model::coverage::{UnfitRow, UnfitRows, UnreadAnswer};
use culprit_model::{ActivityScopeBasis, Result};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

mod chosen;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub use chosen::{Chosen, named_in_a_parameter};

/// SQL Server numbers its sessions from 1 to 32,767.
pub type SessionNumber = u16;
/// A session can run several requests at once.
pub type RequestNumber = (SessionNumber, i64);

/// SQL Server allows no more connections, and a session has seldom more than one request. If a list has more entries, the
/// poll says that it isn't complete. An entry takes about 60 bytes for a session and 100 for a request. With 5,000
/// sessions the whole answer had 620 KB, and even the longest lists stay below the 8 MB that a poll may return.
const MOST_ENTRIES: usize = 32_767;

const AT: &str = "native_observed_at";
const DATABASE: &str = "database_id";
const SESSIONS: &str = "sessions";
const REQUESTS: &str = "requests";

/// The first statement. Its only parameter says whether it looks at the database of the login or at everybody.
///
/// The clock is read before the lists. What had begun by then can't belong to somebody who signed in later.
pub fn query(connections: Option<IdentityDetail>) -> String {
    let list = |values: &[&str], rest: &str| text_list::select(MOST_ENTRIES + 1, values, rest);
    format!(
        "DECLARE /* culprit */ @{AT} datetime2=SYSDATETIME(),@{SESSIONS} varchar(max),@{REQUESTS} varchar(max);
SELECT @{SESSIONS}={sessions} OPTION(MAXDOP 1);
SELECT @{REQUESTS}={requests} OPTION(MAXDOP 1);
{read_transactions}{read_connections}SELECT /* culprit */ CONVERT(varchar(40),@{AT},126) AS {AT},CONVERT(int,DB_ID()) AS {DATABASE},
 @{SESSIONS} AS {SESSIONS},@{REQUESTS} AS {REQUESTS}{transactions}{connections} OPTION(MAXDOP 1)",
        sessions = list(
            &[
                "s.session_id",
                "s.database_id",
                "s.open_transaction_count",
                "CONVERT(varchar(40),CAST(s.login_time AS datetime2),126)",
                "s.status",
            ],
            "FROM sys.dm_exec_sessions s WHERE s.is_user_process=1 AND s.session_id<>@@SPID",
        ),
        requests = list(
            &[
                "r.session_id",
                "r.request_id",
                "ISNULL(r.database_id,0)",
                "ISNULL(r.blocking_session_id,0)",
                "r.wait_type",
                "r.wait_time",
                "r.total_elapsed_time",
                "CONVERT(varchar(40),CAST(r.start_time AS datetime2),126)",
                "r.status",
                "r.granted_query_memory",
                "r.group_id",
            ],
            "FROM sys.dm_exec_requests r WHERE r.session_id<>@@SPID",
        ),
        read_transactions = transactions::declaration(),
        read_connections = connections.map(idle_connections::declaration).unwrap_or_default(),
        transactions = transactions::columns(),
        connections = connections.map(|_| idle_connections::columns()).unwrap_or_default(),
    )
}

#[derive(Debug)]
struct SeenSession {
    number: SessionNumber,
    database: i64,
    open_transactions: i64,
    /// `None` for a session of SQL Server itself. The list has only those of users.
    login: Option<String>,
    state: String,
}

/// Whom a request waits for, from the number that SQL Server has for it. No session has the number 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Blocker {
    /// The workers of a parallel request wait for each other, and that isn't somebody else.
    Nobody,
    Session(SessionNumber),
    /// SQL Server has negative numbers for somebody without a session, or if it doesn't know who it is.
    WithoutASession(i64),
}

impl Blocker {
    fn of(session: SessionNumber, native: i64) -> Self {
        match SessionNumber::try_from(native) {
            Ok(number) if number == 0 || number == session => Self::Nobody,
            Ok(number) => Self::Session(number),
            Err(_) => Self::WithoutASession(native),
        }
    }

    fn session(self) -> Option<SessionNumber> {
        match self {
            Self::Session(number) => Some(number),
            Self::Nobody | Self::WithoutASession(_) => None,
        }
    }

    fn native(self) -> i64 {
        match self {
            Self::Nobody => 0,
            Self::Session(number) => number.into(),
            Self::WithoutASession(native) => native,
        }
    }

    /// Whether a request with this wait needs somebody else to go on.
    fn holds_up(self, wait: Option<&str>) -> bool {
        self != Self::Nobody || wait.is_some_and(is_lock_wait_type)
    }
}

#[derive(Debug)]
struct SeenRequest {
    session: SessionNumber,
    id: i64,
    database: i64,
    waits_for: Blocker,
    wait: Option<String>,
    wait_ms: i64,
    elapsed_ms: i64,
    started: String,
    state: String,
    /// The memory that SQL Server has set aside for its queries, in pages. It's `None` if the server doesn't say it.
    reserved_pages: Option<i64>,
    /// The workload group, which shows who shares a resource pool if the server hides the pool.
    group: Option<String>,
}

impl SeenSession {
    fn of([number, database, open_transactions, login, state]: [&str; 5]) -> Option<Self> {
        Some(Self {
            number: number.parse().ok()?,
            database: database.parse().ok()?,
            open_transactions: open_transactions.parse().ok()?,
            login: Some(native_time(login).ok()?),
            state: state.into(),
        })
    }

    /// The session of SQL Server itself that runs this request.
    fn of_the_server(request: &SeenRequest) -> Self {
        let (number, database, state) = (request.session, request.database, request.state.clone());
        Self { number, database, open_transactions: 0, login: None, state }
    }

    fn is_signed_in(&self) -> bool {
        let lifecycle = MssqlSessionContext::lifecycle_from_native_state(&self.state);
        self.login.as_ref().is_some_and(|login| MssqlSessionContext::login_is_established(login, lifecycle))
    }
}

impl SeenRequest {
    fn of(entry: [&str; 11]) -> Option<Self> {
        let [session, id, database, waits_for, wait, wait_ms, elapsed_ms, started, state, reserved_pages, group] =
            entry;
        let session: SessionNumber = session.parse().ok()?;
        Some(Self {
            session,
            id: id.parse().ok()?,
            database: database.parse().ok()?,
            waits_for: Blocker::of(session, waits_for.parse().ok()?),
            wait: (!wait.is_empty()).then(|| wait.into()),
            wait_ms: wait_ms.parse().ok()?,
            elapsed_ms: elapsed_ms.parse().ok()?,
            started: native_time(started).ok()?,
            state: state.into(),
            reserved_pages: if reserved_pages.is_empty() { None } else { Some(reserved_pages.parse().ok()?) },
            group: (!group.is_empty()).then(|| group.into()),
        })
    }

    /// What its queries had, and whether one of them waited for more. `None` if the server doesn't say it.
    fn reservation(&self) -> Option<query_memory::Reservation> {
        let waits = self.wait.as_deref().is_some_and(is_execution_grant_wait);
        let queries = query_memory::of_request(self.reserved_pages.and_then(|pages| pages.try_into().ok()), waits)?;
        Some(query_memory::Reservation::of_request(&self.started, self.group.as_ref(), &queries))
    }

    fn waits_for_somebody(&self) -> bool {
        self.waits_for.holds_up(self.wait.as_deref())
    }

    fn waits(&self) -> bool {
        self.wait.is_some() || self.waits_for != Blocker::Nobody
    }
}

/// Where the session of a row belongs, and what a read knows about it besides the columns of the row.
#[derive(Clone, Debug)]
pub struct Presence {
    pub scope: ActivityScopeBasis,
    /// Whether the session runs something, also in a database that the poll doesn't look at.
    pub has_request: bool,
    pub transaction: Option<MssqlSessionTransaction>,
    pub connection: Option<MssqlIdleSessionConnection>,
    /// The session or its request was over before its details were read.
    pub moved_on: bool,
    /// The session has a request that this poll doesn't show, and that one waits for somebody. So nobody may say that the
    /// session itself waits for nobody.
    pub waits_unseen: bool,
}

impl Presence {
    /// A read that looks up requests that it already knows needs no roster. Its rows say this themselves.
    pub fn in_row(row: &NativeRow) -> Result<Self> {
        let scope = match integer(row, "scope_basis")? {
            1 => ActivityScopeBasis::RequestDatabase,
            5 => ActivityScopeBasis::OtherDatabase,
            6 => ActivityScopeBasis::InstanceMember,
            _ => return Err(invalid_data()),
        };
        let has_request = !boolean(row, "no_current_request")?;
        Ok(Self { scope, has_request, transaction: None, connection: None, moved_on: false, waits_unseen: false })
    }
}

/// Everybody that the first statement saw.
#[derive(Debug)]
pub struct Roster {
    at: String,
    /// The database of the login.
    own_database: i64,
    /// The one that the poll looks at. `None` if it looks at the whole instance.
    database: Option<i64>,
    sessions: BTreeMap<SessionNumber, SeenSession>,
    /// What the lists had twice.
    unfit_rows: Vec<UnfitRows>,
    /// Those without an entry in that list that wait for the lock of somebody who has one. On a replica, whoever reads a
    /// table can hold up the changes that come from the primary.
    held_up_by_users: BTreeMap<SessionNumber, SeenSession>,
    requests: BTreeMap<SessionNumber, Vec<SeenRequest>>,
    /// A list reached its limit, so somebody is missing who can matter more than those that are there.
    is_cut_off: bool,
    transactions: std::result::Result<OpenTransactions, UnreadAnswer>,
    connections: IdleConnections,
}

/// SQL Server goes on while it makes its list. A number that somebody gave back can then be there again, and whoever began
/// last has it now. Two that began at the same time are the same one. `left_out` gets the others.
fn latest<T, Number: Ord, Began: Ord>(
    listed: Vec<T>,
    number: impl Fn(&T) -> (Number, Began),
    mut left_out: impl FnMut(&T, Ordering),
) -> BTreeMap<Number, T> {
    let mut latest = BTreeMap::<Number, T>::new();
    for row in listed {
        let (its_number, began) = number(&row);
        match latest.entry(its_number) {
            Entry::Vacant(place) => _ = place.insert(row),
            Entry::Occupied(mut place) => {
                let order = number(place.get()).1.cmp(&began);
                let other = if order.is_lt() { place.insert(row) } else { row };
                left_out(&other, order);
            }
        }
    }
    latest
}

impl Roster {
    pub fn unfit_rows(&self) -> &[UnfitRows] {
        &self.unfit_rows
    }

    pub fn read(answer: &NativeRow, of_database: bool) -> Result<Self> {
        let list = |name| text_list::text(answer, name).ok_or_else(invalid_data);
        let sessions = text_list::entries(list(SESSIONS)?).ok_or_else(invalid_data)?;
        let requests = text_list::entries(list(REQUESTS)?).ok_or_else(invalid_data)?;
        let is_cut_off = sessions.len() > MOST_ENTRIES || requests.len() > MOST_ENTRIES;
        let sessions =
            sessions.into_iter().map(SeenSession::of).collect::<Option<Vec<_>>>().ok_or_else(invalid_data)?;
        let requests =
            requests.into_iter().map(SeenRequest::of).collect::<Option<Vec<_>>>().ok_or_else(invalid_data)?;
        let (mut unfit_rows, mut given_again) = (Vec::new(), BTreeSet::new());
        let sessions = latest(
            sessions,
            |session| (session.number, session.login.clone()),
            |ended, order| {
                if order.is_eq() {
                    UnfitRows::record(&mut unfit_rows, UnfitRow::ListedTwice);
                } else {
                    UnfitRows::record(&mut unfit_rows, UnfitRow::EndedSession);
                    given_again.insert(ended.number);
                }
            },
        );
        // A request that began before the session did is one of the session that had the number before.
        let of_an_ended_session = |request: &SeenRequest| {
            let session = sessions.get(&request.session).filter(|session| given_again.contains(&session.number));
            session.is_some_and(|session| session.login.as_ref().is_some_and(|login| request.started < *login))
        };
        let requests = requests.into_iter().filter(|request| !of_an_ended_session(request)).collect();
        // If a session began its next request in between, the one before is over and nobody misses it.
        let number = |request: &SeenRequest| ((request.session, request.id), request.started.clone());
        let requests = latest(requests, number, |_, order| {
            if order.is_eq() {
                UnfitRows::record(&mut unfit_rows, UnfitRow::ListedTwice);
            }
        });
        let requests: Vec<_> = requests.into_values().collect();
        let waits_for_a_user = |request: &&SeenRequest| {
            !sessions.contains_key(&request.session)
                && request.wait.as_deref().is_some_and(is_lock_wait_type)
                && request.waits_for.session().is_some_and(|blocker| sessions.contains_key(&blocker))
        };
        let held_up_by_users = requests.iter().filter(waits_for_a_user);
        let held_up_by_users =
            held_up_by_users.map(|request| (request.session, SeenSession::of_the_server(request))).collect();
        let mut by_session = BTreeMap::<_, Vec<_>>::new();
        for request in requests {
            by_session.entry(request.session).or_default().push(request);
        }
        let own_database = integer(answer, DATABASE)?;
        Ok(Self {
            at: native_time(&text(answer, AT)?)?,
            own_database,
            database: of_database.then_some(own_database),
            sessions,
            unfit_rows,
            held_up_by_users,
            requests: by_session,
            is_cut_off,
            transactions: OpenTransactions::read(answer),
            connections: IdleConnections::read(answer)?,
        })
    }

    /// Why no session of this poll says which transaction it has open.
    pub fn unread_transactions(&self) -> Option<&UnreadAnswer> {
        self.transactions.as_ref().err()
    }

    /// Everybody who had memory for queries, or waited for some.
    pub fn reservations(&self) -> query_memory::Reservations {
        let requests = self.requests.values().flatten();
        let having = requests.filter_map(|request| Some(((request.session, request.id), request.reservation()?)));
        query_memory::Reservations::at(&self.at, having, self.is_cut_off)
    }

    fn transaction(&self, session: SessionNumber) -> Option<&MssqlSessionTransaction> {
        self.transactions.as_ref().ok()?.of(session)
    }

    /// What the session runs in the database that the poll looks at.
    fn requests_here(&self, session: SessionNumber) -> impl Iterator<Item = &SeenRequest> {
        let is_here = |request: &&SeenRequest| self.database.is_none_or(|database| request.database == database);
        self.requests.get(&session).into_iter().flatten().filter(is_here)
    }

    /// Why a session without a request here belongs to this poll, if it does.
    fn idle_scope(&self, session: &SeenSession, blocks_here: bool) -> Option<ActivityScopeBasis> {
        let Some(database) = self.database else { return Some(ActivityScopeBasis::InstanceMember) };
        let (is_here, has_begun_here) = (session.database == database, self.transaction(session.number).is_some());
        if !is_here && !blocks_here && !(has_begun_here && session.open_transactions > 0) {
            return None;
        }
        Some(if has_begun_here {
            ActivityScopeBasis::TransactionDatabase
        } else if is_here {
            ActivityScopeBasis::SessionDatabase
        } else {
            ActivityScopeBasis::BlockingReference
        })
    }
}
