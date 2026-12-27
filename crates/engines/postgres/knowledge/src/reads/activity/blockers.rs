//! Whom the sessions of a poll wait for, asked once and as the poll's last question. A poll that needn't ask it asks for
//! the SQL of new statements instead.
//!
//! PostgreSQL names the blockers of one session at a time, and nobody else can take or release a lock while it looks. So
//! a poll asks only for the first session that waits for each lock, and only if a wait is worth it.
//!
//! Medians on PostgreSQL 18, and the slowest percent of a steady load of 400 short transactions a second next to it, with
//! a question once a second and without one:
//!
//! | sessions that wait | this question | asking for every one of them | slowest 1% with it | without it |
//! |---|---|---|---|---|
//! | 5 | | | 0.7 ms | 0.7 ms |
//! | 50 | | | 7.0 ms | 5.2 ms |
//! | 501 | 1.3 ms | 20 ms | 1.5 ms | 2.0 ms |
//! | 2,001 | 5.8 ms | 1,732 ms | | |
use crate::{
    backend_activity::{by_place_in_line, poll_blockers_sql},
    family::{
        activity::{ActivityRow, DetailTarget, detail_target, target_params, withheld},
        activity_point::BackendPoint,
        statement_texts,
    },
    prepared_transactions,
};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{
    Result, SourceState, UtcInstant, coverage::UnreadAnswer, derived_diagnosis::DerivedUnseen, time::canonical_time,
};
use culprit_postgres_portable::PROFILE;
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop,
    activity::{ActivityBlockingStatus, ActivityFrame, MAX_ACTIVITY_NATIVE_ROWS},
    query_definitions::seen::SeenStatements,
    text_query::{ArrayParameter, QueryRead, Row, TimedQuery},
};
use std::collections::BTreeSet;

/// So many locks at most, each with the session that has waited for it longest.
const MAX_ASKED: usize = 12;
/// One wait can't have more owners in a poll.
pub(in crate::reads) const MAX_BLOCKERS: usize = 64;

/// A poll after its closing check, with what its last question needs to know.
pub struct Polled {
    pub frame: ActivityFrame<BackendPoint>,
    pub(super) version: u32,
    pub(super) database_oid: String,
    pub(super) limit: usize,
    /// The server says when a wait began. If it doesn't, only the time of the waiting statement is known.
    pub(super) dates_waits: bool,
}

struct Blocker {
    /// 0 for a prepared transaction.
    pid: u32,
    owner: ActivityWaitOwner,
    /// The process IDs of those that wait for it, among the sessions that the poll asked about.
    waiters: BTreeSet<String>,
    /// None for a prepared transaction, and for a session that this login may not see.
    row: Option<BackendPoint>,
    /// Why it has no row, if the server says it.
    unseen: Option<DerivedUnseen>,
}

struct Answer {
    at: String,
    blockers: Vec<Blocker>,
    /// None of them was left out.
    complete: bool,
}

impl Polled {
    /// Asks the poll's last question. The poll is complete without the answer, so it only says it if there's none.
    /// Whom a session waits for comes before the SQL of a statement, which the next poll can still ask for.
    pub async fn with_last_question<R: TimedQuery>(
        mut self,
        reader: &mut R,
        seen: Option<&dyn SeenStatements>,
    ) -> ActivityFrame<BackendPoint> {
        let asked = if self.is_worth_asking() { self.first_in_line() } else { vec![] };
        if !asked.is_empty() {
            match self.read(reader, &asked).await {
                Ok(Some(answer)) => {
                    self.attach(&asked, answer);
                    self.name_prepared(reader).await;
                }
                // Nobody of them waits any more.
                Ok(None) => (),
                Err(error) => self.frame.snapshot.coverage.unread_blockers = vec![UnreadAnswer::because_of(&error)],
            }
        } else if let Some(seen) = seen.filter(|_| statement_texts::sessions_name_statements(self.version)) {
            statement_texts::learn(reader, seen, PROFILE.grammar(), &mut self.frame).await;
        }
        self.frame
    }

    async fn name_prepared<R: QueryRead>(&mut self, reader: &mut R) {
        let unnamed = prepared_transactions::behind_unnamed(self.frame.rows.iter_mut());
        if prepared_transactions::name(reader, unnamed).await.is_err() {
            prepared_transactions::not_told(prepared_transactions::behind_unnamed(self.frame.rows.iter_mut()));
        }
    }

    fn waiting(&self) -> impl Iterator<Item = &BackendPoint> {
        self.frame.rows.iter().filter(|row| row.waiting_on_lock == Some(true))
    }

    /// Every busy server has short waits all the time, and they aren't worth a query. If the poll had to leave sessions
    /// out, the blocker can be one of them.
    fn is_worth_asking(&self) -> bool {
        // The waiting statement began before its wait, so its time is never too short. It isn't shown as the wait's.
        let lasts = |row: &BackendPoint| {
            if self.dates_waits { row.wait.as_ref().and_then(|wait| wait.elapsed_ms) } else { row.elapsed_ms }
        };
        let snapshot = &self.frame.snapshot;
        let sessions = snapshot.counted.waiting_for_lock.unwrap_or(self.waiting().count() as u32);
        snapshot.cut_off().is_some()
            || WaitLimit::WAIT.is_long(self.waiting().filter_map(lasts).max())
            || WaitLimit::WAIT.is_crowd(sessions)
    }

    fn first_in_line(&self) -> Vec<BackendPoint> {
        let (first, _) = by_place_in_line(self.waiting().map(|row| (row, row)));
        first.into_iter().take(MAX_ASKED).cloned().collect()
    }

    async fn read<R: QueryRead>(&self, reader: &mut R, asked: &[BackendPoint]) -> Result<Option<Answer>> {
        let targets = asked.iter().map(target).collect::<Result<Vec<_>>>()?;
        let sql = poll_blockers_sql(self.version, MAX_BLOCKERS);
        let rows = reader.query_array_rows(&sql, ArrayParameter::Text(target_params(&targets)), MAX_BLOCKERS).await?;
        let named: Vec<_> = rows.iter().filter(|row| row.text("owner_pid").is_some()).collect();
        let Some(first) = named.first() else { return Ok(None) };
        let at = canonical_time(&text(first, "observed_at")?)?;
        if UtcInstant::parse(&at)? < UtcInstant::parse(&self.frame.snapshot.observed_until)? {
            return Err(CollectionStop::SourceChanged.error());
        }
        let all: usize = text(first, "blockers")?.parse().map_err(|_| invalid())?;
        let blockers = named.into_iter().map(|row| self.decode(row)).collect::<Result<Vec<_>>>()?;
        let known: BTreeSet<_> = asked.iter().map(|row| &row.key.session.id).collect();
        if blockers.iter().any(|one| one.waiters.is_empty() || !one.waiters.iter().all(|pid| known.contains(pid))) {
            return Err(invalid());
        }
        let complete = blockers.len() == all;
        Ok(Some(Answer { at, blockers, complete }))
    }

    fn decode(&self, row: &Row) -> Result<Blocker> {
        let pid: u32 = text(row, "owner_pid")?.parse().map_err(|_| invalid())?;
        let waiters: Vec<u32> = serde_json::from_str(&text(row, "blocking_waiters")?).map_err(|_| invalid())?;
        let point = match row.text("pid") {
            Some(_) => ActivityRow::decode(row, &self.database_oid, PROFILE.grammar())?
                .map(ActivityRow::into_point)
                .transpose()?
                .map(super::as_polled),
            None => None,
        };
        let owner = if pid == 0 {
            prepared_transactions::any()
        } else {
            let generation = point.as_ref().map(|point| point.key.session.generation.clone());
            ActivityWaitOwner::Session { id: pid.to_string(), generation }
        };
        let waiters = waiters.iter().map(u32::to_string).collect();
        Ok(Blocker { pid, owner, waiters, row: point, unseen: withheld(row) })
    }

    fn attach(&mut self, asked: &[BackendPoint], Answer { at, blockers, complete }: Answer) {
        for row in &mut self.frame.rows {
            let waiter = &row.key.session.id;
            let is_asked = asked.iter().any(|one| one.key == row.key);
            let named = blockers.iter().filter(|blocker| is_asked && blocker.waiters.contains(waiter));
            let named: Vec<_> = named.collect();
            let owners: Vec<_> = named.iter().map(|blocker| blocker.owner.clone()).collect();
            // Without an owner, the wait ended before the server was asked.
            if let Some(wait) = row.wait.as_mut().filter(|_| !owners.is_empty()) {
                wait.owners = owners;
                row.blocking_status =
                    if complete { ActivityBlockingStatus::Known } else { ActivityBlockingStatus::Unknown };
                let unseen =
                    named.iter().filter_map(|blocker| Some((blocker.pid.to_string(), blocker.unseen.clone()?)));
                row.session_context.unseen_owners.extend(unseen);
            }
        }
        // What a session did when the poll saw it stays as it is. Only those that it didn't see are added.
        let is_in =
            |rows: &[BackendPoint], one: &BackendPoint| rows.iter().any(|row| row.key.session == one.key.session);
        let (seen, added): (Vec<_>, Vec<_>) =
            blockers.into_iter().filter_map(|blocker| blocker.row).partition(|row| is_in(&self.frame.rows, row));
        self.add(added, |row| is_in(asked, row) || is_in(&seen, row));
        self.frame.context.observed_until.clone_from(&at);
        self.frame.snapshot.observed_until = at;
    }

    /// The last sessions of a poll are the least useful ones. If there's no room, they give their places to the blockers
    /// and count as left out. `is_needed` says who stays.
    fn add(&mut self, mut added: Vec<BackendPoint>, is_needed: impl Fn(&BackendPoint) -> bool) {
        let ActivityFrame { snapshot, rows, .. } = &mut self.frame;
        // A poll that left sessions out has counted all of its database, so only the others are new to the count.
        let left_some_out = snapshot.cut_off().is_some();
        for row in &added {
            if left_some_out && super::is_counted(row) {
                snapshot.counted.no_longer_say_who_is_missing(row);
            } else {
                snapshot.native_rows = (snapshot.native_rows + 1).min(MAX_ACTIVITY_NATIVE_ROWS);
                snapshot.counted.add(row);
            }
        }
        let excess = (rows.len() + added.len()).saturating_sub(self.limit);
        if excess > 0 {
            let spare = rows.iter().enumerate().rev().filter(|(_, row)| !is_needed(row)).map(|(at, _)| at);
            for at in spare.take(excess).collect::<Vec<_>>() {
                rows.remove(at);
            }
            added.truncate(self.limit.saturating_sub(rows.len()));
            snapshot.coverage.stopped = Some(CollectionStop::RowLimit);
            snapshot.coverage.complete_scope = false;
            snapshot.coverage.state = SourceState::Partial;
        }
        rows.append(&mut added);
        snapshot.observations = rows.len() as u32;
        snapshot.coverage.records = snapshot.observations;
    }
}

fn target(row: &BackendPoint) -> Result<DetailTarget> {
    detail_target(&row.key, row.key.request.as_ref().map(|request| request.generation.as_str()))
}

fn text(row: &Row, name: &str) -> Result<String> {
    row.text(name).ok_or_else(invalid)
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
