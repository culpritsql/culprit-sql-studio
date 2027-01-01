//! Which sessions of the roster a poll shows, and what each of them was doing.
//!
//! The two statements of a poll see two moments, and SQL Server gives the number of a session that ended to the next one.
//! So the details belong to a session only if its login time is the same, and to a request only if its number and its
//! start are the same too. Otherwise the poll shows what the roster says, and that the session has moved on.
//! If a session waits in a request that nobody shows, because that began in between or works in another database, the
//! chain can go on behind it, and its row says so.
use super::{Blocker, Presence, RequestNumber, Roster, SeenRequest, SeenSession, SessionNumber};
use crate::activity::reads::session_context::RESERVED_PAGES;
use crate::activity::waits::is_execution_grant_wait;
use crate::replication::recovery::is_redo;
use crate::row::{NativeRow, Val, invalid_data, optional_counter, optional_signed_integer, optional_text};
use crate::sql_time::native_time;
use culprit_model::{ActivityScopeBasis, Result};
use culprit_protocol::activity::{CountedSessions, FIRST_OF_EACH_KIND};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, VecDeque},
};

/// So many of those with the most memory for queries are never cut off while somebody waits for some. An incident lists no
/// more, and the rest is counted.
const MOST_WITH_MEMORY: usize = 32;

/// In the order in which a poll keeps them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Matters {
    /// Holds others up and waits for nobody, so every chain that it is in begins with it.
    BeginsAChain,
    HoldsOthersUp,
    HasMemory,
    WaitsForSomebody,
    WaitsForMemory,
    Waits,
    Runs,
    HasATransaction,
    Nothing,
}

struct Actor<'a> {
    session: &'a SeenSession,
    request: Option<&'a SeenRequest>,
    scope: ActivityScopeBasis,
}

/// The sessions that a poll shows.
pub struct Chosen<'a> {
    roster: &'a Roster,
    actors: Vec<Actor<'a>>,
    /// How many belong to this poll, also those that it doesn't show.
    pub in_scope: usize,
    pub counted: CountedSessions,
    /// Those that belong to this poll and that it doesn't show.
    pub left_out: BTreeSet<SessionNumber>,
    /// The session that a question is about and everybody that it waits for, whether this poll shows them or not.
    pub chain: BTreeSet<SessionNumber>,
    /// Whether somebody is missing whom this poll has to show.
    pub is_cut_off: bool,
}

/// Everybody that belongs to a poll, in the order in which it keeps them.
struct InScope<'a> {
    actors: Vec<(Matters, Actor<'a>)>,
    counted: CountedSessions,
}

impl Roster {
    /// The sessions that matter most, and how many there are of each kind.
    ///
    /// Whoever holds others up comes first, so a session that waits is never shown without the one that it waits for, as
    /// long as SQL Server shows that one at all. In front of them stands who waits for nobody, because even a chain that is
    /// longer than the list is shown with its beginning. If somebody waits for the memory of a query, those that have the most of
    /// it come next. Then come those that wait for another session or for that memory, the longest wait first,
    /// those that wait for something else, those that run, those that only have a transaction open, the oldest first, and
    /// at last everybody else.
    ///
    /// The first of each kind and the requests that have run longest have a place in any case.
    pub fn choose(&self, most: usize) -> Chosen<'_> {
        let everybody = self.in_scope();
        let is_cut_off = self.is_cut_off || everybody.actors.len() > most;
        Chosen { is_cut_off, ..self.chosen(everybody, |place| place < most) }
    }

    /// The sessions that a question about a chain of locks needs: the one that it asks about, and all that wait, run
    /// something, have a transaction open or hold somebody up.
    ///
    /// Only the chain in front of that session ends up in the answer, so it never makes room for anybody. The others are
    /// there because the chain can change before the second statement: a lock that is released goes to one of them.
    /// Whoever is only connected takes no part, so a full pool of idle connections costs nothing here.
    pub fn choose_chain(&self, asked: SessionNumber, most: usize) -> Chosen<'_> {
        let everybody = self.in_scope();
        let chain = self.chain_of(asked);
        let place_in_chain = |actor: &Actor<'_>| chain.get(&actor.session.number).copied().unwrap_or(usize::MAX);
        let mut wanted: Vec<_> = everybody.actors.iter().enumerate().collect();
        wanted.retain(|(_, (matters, actor))| *matters != Matters::Nothing || actor.session.number == asked);
        wanted.sort_by_key(|(_, (_, actor))| place_in_chain(actor));
        let wanted: BTreeSet<_> = wanted.into_iter().take(most).map(|(place, _)| place).collect();
        let chosen = self.chosen(everybody, |place| wanted.contains(&place));
        let is_cut_off = self.is_cut_off || chosen.left_out.contains(&asked);
        Chosen { is_cut_off, chain: chain.into_keys().collect(), ..chosen }
    }

    /// Everybody that this session waits for, directly or through others, and the place of each of them in that chain.
    fn chain_of(&self, asked: SessionNumber) -> BTreeMap<SessionNumber, usize> {
        let mut chain = BTreeMap::from([(asked, 0)]);
        let mut next = VecDeque::from([asked]);
        while let Some(session) = next.pop_front() {
            for request in self.requests.get(&session).into_iter().flatten() {
                let Some(blocker) = request.waits_for.session() else { continue };
                if !chain.contains_key(&blocker) {
                    chain.insert(blocker, chain.len());
                    next.push_back(blocker);
                }
            }
        }
        chain
    }

    fn chosen<'a>(&'a self, everybody: InScope<'a>, is_shown: impl Fn(usize) -> bool) -> Chosen<'a> {
        let InScope { actors, counted } = everybody;
        let in_scope = actors.len();
        let (mut shown, mut left_out) = (Vec::new(), BTreeSet::new());
        for (place, (_, actor)) in actors.into_iter().enumerate() {
            if is_shown(place) {
                shown.push(actor);
            } else {
                left_out.insert(actor.session.number);
            }
        }
        let (chain, is_cut_off) = (BTreeSet::new(), self.is_cut_off);
        Chosen { roster: self, actors: shown, in_scope, counted, left_out, chain, is_cut_off }
    }

    fn in_scope(&self) -> InScope<'_> {
        let blockers: BTreeSet<_> =
            self.requests.values().flatten().filter_map(|request| request.waits_for.session()).collect();
        let everybody = || self.sessions.values().chain(self.held_up_by_users.values());
        let here = everybody().flat_map(|session| self.requests_here(session.number));
        let blockers_here: BTreeSet<_> = here.filter_map(|request| request.waits_for.session()).collect();
        let with_memory = self.with_awaited_memory();
        let (mut waiting, mut running, mut idle_in_transaction) = (0, 0, 0);
        let mut actors = Vec::new();
        for session in everybody() {
            let transaction = self.transaction(session.number);
            let since = transaction.and_then(|open| open.began_without_offset.as_deref());
            let place = |matters, lasts: Option<i64>, request: Option<&SeenRequest>| {
                let matters = match request {
                    _ if !blockers.contains(&session.number) => matters,
                    Some(request) if request.waits_for_somebody() => Matters::HoldsOthersUp,
                    _ => Matters::BeginsAChain,
                };
                (matters, Reverse(lasts), since.is_none(), since, session.number, request.map(|request| request.id))
            };
            let mut runs_here = false;
            for request in self.requests_here(session.number) {
                runs_here = true;
                running += 1;
                waiting += u32::from(request.waits());
                let (matters, lasts) = if with_memory.contains(&(request.session, request.id)) {
                    (Matters::HasMemory, request.reserved_pages)
                } else if request.waits_for != Blocker::Nobody {
                    (Matters::WaitsForSomebody, request.wait.is_some().then_some(request.wait_ms))
                } else if request.wait.as_deref().is_some_and(is_execution_grant_wait) {
                    (Matters::WaitsForMemory, Some(request.wait_ms))
                } else if request.wait.is_some() {
                    (Matters::Waits, Some(request.elapsed_ms))
                } else {
                    (Matters::Runs, Some(request.elapsed_ms))
                };
                let scope = match self.database {
                    Some(_) => ActivityScopeBasis::RequestDatabase,
                    None => ActivityScopeBasis::InstanceMember,
                };
                let request = Some(request);
                actors.push((place(matters, lasts, request), Actor { session, request, scope }));
            }
            let is_idle = !runs_here && session.login.is_some();
            let idle_scope = || self.idle_scope(session, blockers_here.contains(&session.number));
            let Some(scope) = is_idle.then(idle_scope).flatten() else { continue };
            idle_in_transaction += u32::from(transaction.is_some() || session.open_transactions > 0);
            let matters = if session.open_transactions > 0 { Matters::HasATransaction } else { Matters::Nothing };
            actors.push((place(matters, None, None), Actor { session, request: None, scope }));
        }
        actors.sort_by_key(|(place, _)| *place);
        let actors = self.with_the_first_of_each_kind_in_front(
            actors.into_iter().map(|((matters, ..), actor)| (matters, actor)).collect(),
        );
        let counted = CountedSessions {
            // A request can wait for another reason than a lock, so that kind has no count of its own.
            waiting_for_lock: None,
            waiting: Some(waiting),
            running: Some(running),
            // Without its transactions the roster also leaves out sessions that have one here and are in another database.
            idle_in_transaction: self.transactions.is_ok().then_some(idle_in_transaction),
        };
        InScope { actors, counted }
    }

    /// A crowd of one kind can be larger than a whole list, and must not hide the others. All that hold somebody up stay in
    /// front, and whoever is only connected needs no place.
    fn with_the_first_of_each_kind_in_front<'a>(&self, actors: Vec<(Matters, Actor<'a>)>) -> Vec<(Matters, Actor<'a>)> {
        let longest = self.first_requests(FIRST_OF_EACH_KIND, |request| Some(request.elapsed_ms));
        let mut of_kind = BTreeMap::<_, usize>::new();
        let (mut first, others): (Vec<_>, Vec<_>) = actors.into_iter().partition(|(matters, actor)| {
            let before = of_kind.entry(*matters).or_default();
            *before += 1;
            let ran_longest = actor.request.is_some_and(|request| longest.contains(&(request.session, request.id)));
            match matters {
                Matters::BeginsAChain | Matters::HoldsOthersUp => true,
                Matters::Nothing => false,
                _ => ran_longest || *before <= FIRST_OF_EACH_KIND,
            }
        });
        first.extend(others);
        first
    }

    /// Those that have the most memory for their queries. Nobody, if no request here waits for some.
    fn with_awaited_memory(&self) -> BTreeSet<RequestNumber> {
        let here = || self.sessions.keys().flat_map(|session| self.requests_here(*session));
        if !here().any(|request| request.wait.as_deref().is_some_and(is_execution_grant_wait)) {
            return BTreeSet::new();
        }
        self.first_requests(MOST_WITH_MEMORY, |request| request.reserved_pages.filter(|pages| *pages > 0))
    }

    /// The requests here of which this number is the largest.
    fn first_requests(&self, most: usize, number: impl Fn(&SeenRequest) -> Option<i64>) -> BTreeSet<RequestNumber> {
        let here = self.sessions.keys().flat_map(|session| self.requests_here(*session));
        let mut having: Vec<_> =
            here.filter_map(|request| Some((Reverse(number(request)?), (request.session, request.id)))).collect();
        having.sort_unstable();
        having.into_iter().take(most).map(|(_, request)| request).collect()
    }
}

/// Who a session is. That stays the same as long as it is signed in, whatever it runs.
const WHO: [&str; 6] =
    ["program_name", "login_name", "host_name", "client_interface_name", "host_process_id", "client_version"];

/// The parameter that names sessions: a 1 at the position of each number, and a 0 for everybody else. With a list of numbers
/// the server would go through the whole list for each of its sessions.
pub fn named_in_a_parameter(sessions: impl Iterator<Item = SessionNumber>) -> String {
    let mut wanted = Vec::new();
    for position in sessions.map(usize::from) {
        wanted.resize(wanted.len().max(position), '0');
        if let Some(this) = position.checked_sub(1).and_then(|index| wanted.get_mut(index)) {
            *this = '1';
        }
    }
    wanted.into_iter().collect()
}

impl Chosen<'_> {
    /// Names these sessions for the second statement.
    pub fn parameter(&self) -> String {
        named_in_a_parameter(self.actors.iter().map(|actor| actor.session.number))
    }

    /// One row for each of these sessions, from the answer to the second statement.
    pub fn rows(&self, answer: &[NativeRow]) -> Result<Vec<(NativeRow, Presence)>> {
        let details = Details::read(answer, self.roster.own_database)?;
        let (mut rows, mut known) = (Vec::with_capacity(self.actors.len()), BTreeSet::new());
        for actor in &self.actors {
            let same_session = details.of(actor.session);
            // SQL Server has more work of its own that waits for a moment, and that is nobody's trouble.
            if actor.session.login.is_none() && !actor.is_redo_in(&same_session)? {
                continue;
            }
            let (row, presence) = self.row(actor, &same_session, &details)?;
            // If a session has ended, none of its requests can be proven any more. It is still there only once.
            if known.insert((actor.session.number, optional_counter(&row, "request_id")?)) {
                rows.push((row, presence));
            }
        }
        Ok(rows)
    }

    fn row(
        &self,
        actor: &Actor<'_>,
        same_session: &[&NativeRow],
        details: &Details<'_>,
    ) -> Result<(NativeRow, Presence)> {
        let (roster, session) = (self.roster, actor.session);
        // Between two sights of the same login the number was never somebody else's.
        let is_its_own = |began: &str| !same_session.is_empty() || began <= roster.at.as_str();
        let transaction = roster.transaction(session.number);
        let transaction = transaction.filter(|open| open.began_without_offset.as_deref().is_some_and(is_its_own));
        let waits_unseen = self.waits_unseen(session.number, same_session)?;
        let mut presence = Presence {
            scope: actor.scope,
            has_request: waits_unseen || roster.requests.contains_key(&session.number),
            transaction: transaction.cloned(),
            connection: None,
            moved_on: false,
            waits_unseen,
        };
        for row in same_session {
            if actor.is_in(row)? {
                presence.connection = roster.connections.of(session.number);
                let row = if session.login.is_none() { without_duration(row) } else { (*row).clone() };
                return Ok((with_memory(row, actor.request), presence));
            }
        }
        presence.moved_on = true;
        // SQL Server resets a pooled session before its next login, and has already ended its request by then.
        let request = actor.request.filter(|request| session.is_signed_in() && is_its_own(&request.started));
        let seen = self.as_seen(session, request, same_session.first().copied(), details);
        Ok((with_memory(seen, request), presence))
    }

    /// Whether the session waits for somebody in a request that isn't shown. That can be one in another database, of which
    /// only the first statement says something, or one of these rows that has begun since then.
    fn waits_unseen(&self, session: SessionNumber, same_session: &[&NativeRow]) -> Result<bool> {
        let of_session = || self.actors.iter().filter(|actor| actor.session.number == session);
        let is_shown = |id| of_session().any(|actor| actor.request.is_some_and(|shown| shown.id == id));
        let mut requests = self.roster.requests.get(&session).into_iter().flatten();
        if requests.any(|request| request.waits_for_somebody() && !is_shown(request.id)) {
            return Ok(true);
        }
        for row in same_session {
            if !waits_for_somebody(session, row)? {
                continue;
            }
            let mut is_shown = false;
            for actor in of_session() {
                is_shown |= actor.is_in(row)?;
            }
            if !is_shown {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What the roster says, in the columns of the second statement. Those before the number of the session describe the
    /// server, and all others the session.
    fn as_seen(
        &self,
        session: &SeenSession,
        request: Option<&SeenRequest>,
        who: Option<&NativeRow>,
        details: &Details<'_>,
    ) -> NativeRow {
        let words = |value: &str| Val::Text(value.into());
        let name_of = |database| details.databases.get(&database).cloned().unwrap_or(Val::Null);
        let mut seen = BTreeMap::from([
            ("session_id", Val::Int(session.number.into())),
            ("session_generation", session.login.as_deref().map_or(Val::Null, words)),
            ("open_transaction_count", Val::Int(session.open_transactions)),
            ("state", words(request.map_or(&session.state, |request| &request.state))),
            ("session_context_collected", Val::Int(1)),
            ("native_session_state", words(&session.state)),
            ("session_database_id", Val::Int(session.database)),
            ("session_database_name", name_of(session.database)),
            ("session_database", name_of(request.map_or(session.database, |request| request.database))),
        ]);
        if let Some(request) = request {
            seen.extend([
                ("request_id", Val::Int(request.id)),
                ("request_generation", words(&request.started)),
                ("request_database_id", Val::Int(request.database)),
                ("elapsed_ms", Val::Int(request.elapsed_ms)),
                ("blocking_session_id", Val::Int(request.waits_for.native())),
            ]);
            if let Some(wait) = &request.wait {
                seen.extend([("wait_type", words(wait)), ("wait_ms", Val::Int(request.wait_ms))]);
            }
            if let Some(blocker) = request.waits_for.session().and_then(|number| self.roster.sessions.get(&number)) {
                seen.insert("blocker_generation", blocker.login.as_deref().map_or(Val::Null, words));
            }
        }
        let mut of_the_session = false;
        NativeRow::new(details.template.columns().map(|(name, value)| {
            of_the_session |= name == "session_id";
            let known = || seen.get(name).or_else(|| who.filter(|_| WHO.contains(&name))?.get(name));
            let value = if of_the_session { known().unwrap_or(&Val::Null) } else { value };
            (name, value.clone())
        }))
    }
}

/// The second statement doesn't ask for the memory of a request, because the roster has it of everybody at one moment.
fn with_memory(row: NativeRow, request: Option<&SeenRequest>) -> NativeRow {
    row.with(RESERVED_PAGES, request.and_then(|request| request.reserved_pages).map_or(Val::Null, Val::Int))
}

/// The redo runs as long as its database is there. So the time since its start doesn't say that anything takes long.
fn without_duration(row: &NativeRow) -> NativeRow {
    row.clone().with("elapsed_ms", Val::Null)
}

fn waits_for_somebody(session: SessionNumber, row: &NativeRow) -> Result<bool> {
    let blocker = optional_signed_integer(row, "blocking_session_id")?.unwrap_or(0);
    Ok(Blocker::of(session, blocker).holds_up(optional_text(row, "wait_type")?.as_deref()))
}

/// The answer to the second statement.
struct Details<'a> {
    /// The server answers with a row even if none of the sessions is left.
    template: &'a NativeRow,
    /// By the number and the login time.
    by_session: BTreeMap<(SessionNumber, String), Vec<&'a NativeRow>>,
    /// The names of the databases that the answer mentions.
    databases: BTreeMap<i64, Val>,
}

impl<'a> Details<'a> {
    fn read(answer: &'a [NativeRow], own_database: i64) -> Result<Self> {
        let template = answer.first().ok_or_else(invalid_data)?;
        let own_name = template.get("database_name").cloned().unwrap_or(Val::Null);
        let mut databases = BTreeMap::from([(own_database, own_name)]);
        let mut by_session = BTreeMap::<_, Vec<_>>::new();
        for row in answer {
            let session = (optional_counter(row, "session_id")?, optional_text(row, "session_generation")?);
            let (Some(number), Some(login)) = session else { continue };
            let number = number.parse().map_err(|_| invalid_data())?;
            by_session.entry((number, native_time(&login)?)).or_default().push(row);
            if let (Some(Val::Int(id)), Some(name)) = (row.get("session_database_id"), row.get("session_database_name"))
            {
                databases.entry(*id).or_insert_with(|| name.clone());
            }
        }
        Ok(Self { template, by_session, databases })
    }

    /// The rows of the same login. Nobody knows the login of a session of SQL Server itself, and nobody else gets its
    /// number.
    fn of(&self, session: &SeenSession) -> Vec<&'a NativeRow> {
        let is_the_same = |(number, login): &(SessionNumber, String)| {
            *number == session.number && session.login.as_ref().is_none_or(|known| known == login)
        };
        let from = (session.number, session.login.clone().unwrap_or_default());
        let rows = self.by_session.range(from..).take_while(|(known, _)| is_the_same(known));
        rows.flat_map(|(_, rows)| rows).copied().collect()
    }
}

impl Actor<'_> {
    /// Whether this row of the same session is about the same request, or about none like the roster.
    fn is_in(&self, row: &NativeRow) -> Result<bool> {
        let id = optional_counter(row, "request_id")?;
        let Some(request) = self.request else { return Ok(id.is_none()) };
        let started = optional_text(row, "request_generation")?.map(|at| native_time(&at)).transpose()?;
        Ok(id == Some(request.id.to_string()) && started.as_deref() == Some(&request.started))
    }

    fn is_redo_in(&self, rows: &[&NativeRow]) -> Result<bool> {
        for row in rows {
            if self.is_in(row)? && optional_text(row, "command")?.as_deref().is_some_and(is_redo) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
