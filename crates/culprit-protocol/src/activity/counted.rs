//! How many sessions of each kind a server had. A read that stopped at its limit can still have all of one kind.
use super::{ActivityLock, ActivityPoint, ActivitySession};
use culprit_model::ActivityKey;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What a session did at the moment of a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// Its request waits for a lock.
    WaitsForLock,
    /// Its request waits for anything.
    Waits,
    /// It runs a request.
    Runs,
    /// It runs nothing and has a transaction open.
    IdleInTransaction,
}

impl SessionKind {
    /// What the owner of `key` has to be for as long as the key names it. `None` if it can be anything.
    pub(super) fn of(key: &ActivityKey) -> Option<Self> {
        match key {
            ActivityKey { request: Some(_), .. } => Some(Self::Runs),
            ActivityKey { transaction: Some(_), .. } => Some(Self::IdleInTransaction),
            _ => None,
        }
    }

    /// The kinds that everybody of this kind belongs to.
    const fn within(self) -> &'static [Self] {
        match self {
            Self::WaitsForLock => &[Self::WaitsForLock, Self::Waits, Self::Runs],
            Self::Waits => &[Self::Waits, Self::Runs],
            Self::Runs => &[Self::Runs],
            Self::IdleInTransaction => &[Self::IdleInTransaction],
        }
    }

    pub(super) fn includes<S: ActivitySession, L: ActivityLock>(self, row: &ActivityPoint<S, L>) -> bool {
        let runs = row.key.request.is_some();
        match self {
            Self::WaitsForLock => runs && row.waiting_on_lock == Some(true),
            Self::Waits => runs && row.wait.is_some(),
            Self::Runs => runs,
            Self::IdleInTransaction => {
                !runs && (row.key.transaction.is_some() || row.open_transactions.is_some_and(|open| open > 0))
            }
        }
    }
}

/// Rows of the server for each kind of session. It counts them in the statement of the read and before its limit, so
/// both belong to the same moment. `None` for a kind that it doesn't count.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CountedSessions {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waiting_for_lock: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub waiting: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub running: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub idle_in_transaction: Option<u32>,
}

impl CountedSessions {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    const fn of(&self, kind: SessionKind) -> Option<u32> {
        match kind {
            SessionKind::WaitsForLock => self.waiting_for_lock,
            SessionKind::Waits => self.waiting,
            SessionKind::Runs => self.running,
            SessionKind::IdleInTransaction => self.idle_in_transaction,
        }
    }

    pub(super) fn is_valid_for(&self, all: u32) -> bool {
        let Self { waiting_for_lock, waiting, running, idle_in_transaction } = *self;
        let mut counted = [waiting_for_lock, waiting, running, idle_in_transaction].into_iter().flatten();
        counted.all(|rows| rows <= all)
    }

    /// For a server that can't count them, and a read that has all of its sessions.
    pub fn of_all<'r, S: ActivitySession + 'r, L: ActivityLock + 'r>(
        rows: impl IntoIterator<Item = &'r ActivityPoint<S, L>>,
    ) -> Self {
        let none = Some(0);
        let mut counted = Self { waiting_for_lock: none, waiting: none, running: none, idle_in_transaction: none };
        rows.into_iter().for_each(|row| counted.add(row));
        counted
    }

    /// One session more, which the read found after the server had counted.
    pub fn add<S: ActivitySession, L: ActivityLock>(&mut self, row: &ActivityPoint<S, L>) {
        self.of_its_kinds(row).filter_map(Option::as_mut).for_each(|counted| *counted += 1);
    }

    /// The read left out a session that the server had counted, and then read it on its own. By then it can be of
    /// another kind, so the number of these kinds no longer shows who is missing.
    pub fn no_longer_say_who_is_missing<S: ActivitySession, L: ActivityLock>(&mut self, row: &ActivityPoint<S, L>) {
        self.of_its_kinds(row).for_each(|counted| *counted = None);
    }

    fn of_its_kinds<S: ActivitySession, L: ActivityLock>(
        &mut self,
        row: &ActivityPoint<S, L>,
    ) -> impl Iterator<Item = &mut Option<u32>> {
        let Self { waiting_for_lock, waiting, running, idle_in_transaction } = self;
        let kinds = [
            (SessionKind::WaitsForLock, waiting_for_lock),
            (SessionKind::Waits, waiting),
            (SessionKind::Runs, running),
            (SessionKind::IdleInTransaction, idle_in_transaction),
        ];
        kinds.into_iter().filter(move |(kind, _)| kind.includes(row)).map(|(_, counted)| counted)
    }

    /// Whether these are all the sessions of `kind` that the server counted.
    pub fn are_all_in<'r, S: ActivitySession + 'r, L: ActivityLock + 'r>(
        &self,
        kind: SessionKind,
        rows: impl Iterator<Item = &'r ActivityPoint<S, L>> + Clone,
    ) -> bool {
        self.are_all_listed(kind, |kind| rows.clone().filter(|row| kind.includes(row)).count())
    }

    /// Whether a read has every session of `kind`. `listed` says how many of a kind it has.
    pub(super) fn are_all_listed(&self, kind: SessionKind, listed: impl Fn(SessionKind) -> usize) -> bool {
        let is_whole = |kind: &SessionKind| self.of(*kind).is_some_and(|counted| counted as usize == listed(*kind));
        kind.within().iter().any(is_whole)
    }
}

#[cfg(test)]
mod tests {
    use super::{CountedSessions, SessionKind};

    const COUNTED: CountedSessions =
        CountedSessions { waiting_for_lock: None, waiting: Some(20), running: Some(700), idle_in_transaction: Some(3) };

    #[test]
    fn a_kind_is_whole_if_the_read_has_as_many_of_it_as_the_server_counted() {
        let whole = |kind: SessionKind, waiting: usize, running: usize| {
            COUNTED.are_all_listed(kind, |kind| match kind {
                SessionKind::WaitsForLock => waiting,
                SessionKind::Waits => waiting,
                SessionKind::Runs => running,
                SessionKind::IdleInTransaction => 2,
            })
        };
        for kind in [SessionKind::WaitsForLock, SessionKind::Waits] {
            assert!(whole(kind, 20, 499), "everybody who waits for a lock waits");
            assert!(!whole(kind, 19, 499), "one of them isn't in the list");
            assert!(whole(kind, 19, 700), "nobody who runs is missing, so the server counted another one as waiting");
        }
        assert!(!whole(SessionKind::Runs, 20, 499) && whole(SessionKind::Runs, 0, 700));
        assert!(!whole(SessionKind::IdleInTransaction, 20, 700));
        let nothing = CountedSessions::default();
        assert!(nothing.is_empty() && !nothing.are_all_listed(SessionKind::Runs, |_| 0), "nobody counted them");
    }

    #[test]
    fn a_kind_never_has_more_sessions_than_the_server() {
        assert!(COUNTED.is_valid_for(700) && !COUNTED.is_valid_for(699));
    }
}
