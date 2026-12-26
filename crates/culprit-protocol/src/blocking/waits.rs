//! Where a session stands among those who wait for each other. `culprit-checks` decides who belongs together and where a
//! chain ends.
use crate::activity::{ActivityPoint, ActivityWaitOwner};
use culprit_model::{
    ActivityKey,
    derived_diagnosis::{DerivedTransactionStart, DerivedUnseen},
    identity::valid_activity_label,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Whom others wait for, as a later read can recognize it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WaitHead {
    pub owner: ActivityWaitOwner,
    /// `None` if the read didn't see one.
    pub transaction: Option<String>,
}

impl WaitHead {
    pub fn is_valid(&self) -> bool {
        self.owner.is_valid()
            && (self.owner.has_causal_identity() || self.number().is_some() && self.transaction.is_none())
            && self.transaction.as_deref().is_none_or(valid_activity_label)
    }

    /// The number of a session, if the server said nothing else about it. Another session can have the same one later.
    pub fn number(&self) -> Option<&str> {
        match &self.owner {
            ActivityWaitOwner::Session { id, generation: None } => Some(id),
            _ => None,
        }
    }

    /// Whether this is the row of the session itself, and not of somebody who waits for it.
    pub fn is_session_of(&self, key: &ActivityKey) -> bool {
        self.owner.session().as_ref() == Some(&key.session)
    }
}

/// A session or a transaction in a chain.
pub struct WaitNode<'a, Row> {
    pub party: ActivityWaitOwner,
    /// One for each request that it runs. Empty if only others named it.
    pub rows: Vec<&'a Row>,
    /// Why there is no row. `None` if there is one, or if nobody can say it.
    pub unseen: Option<DerivedUnseen>,
    pub position: WaitPosition,
    /// How many requests wait for it directly: those that the read names, or as many as the server counted if that is more.
    pub waiters: usize,
    /// `None` if a later read can't recognize it.
    pub identity: Option<WaitHead>,
}

impl<Row> Clone for WaitNode<'_, Row> {
    fn clone(&self) -> Self {
        Self {
            party: self.party.clone(),
            rows: self.rows.clone(),
            unseen: self.unseen.clone(),
            position: self.position,
            waiters: self.waiters,
            identity: self.identity.clone(),
        }
    }
}

impl<'a, Session, Lock> WaitNode<'a, ActivityPoint<Session, Lock>> {
    /// The row that says what a session did: that of its request, if it had one.
    pub fn row(&self) -> Option<&'a ActivityPoint<Session, Lock>> {
        self.rows.iter().find(|row| row.key.request.is_some()).or(self.rows.first()).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitPosition {
    Waits,
    /// It waits for nobody: a complete read shows that, or it is a transaction without a session.
    End,
    /// Others wait for it, and nothing shows whether it waits too. The chain may go on behind it.
    LastKnown,
}

/// What one read shows about the wait of one request, or about those who wait for one session.
pub struct WaitPlace<'a, Row> {
    /// The first one that the server named as the blocker.
    pub blocker: Option<WaitNode<'a, Row>>,
    /// Whom that one waited for itself, if the server named only one.
    pub behind: Option<ActivityWaitOwner>,
    /// The only one at which everything ends that kept this request waiting. For a session that waits for nobody, it is
    /// that session.
    pub root: Option<WaitNode<'a, Row>>,
    /// How many sessions wait for `root`, directly or behind others. The server can count more than the read names.
    pub waiters: u32,
    /// Of these, the request with the longest measured wait.
    pub longest: Option<&'a Row>,
    /// Whether `root` took the lock in what it runs, or ran last. It follows from two times and is never proven.
    pub lock_start: Option<DerivedTransactionStart>,
}

impl<Row> Default for WaitPlace<'_, Row> {
    fn default() -> Self {
        Self { blocker: None, behind: None, root: None, waiters: 0, longest: None, lock_start: None }
    }
}
