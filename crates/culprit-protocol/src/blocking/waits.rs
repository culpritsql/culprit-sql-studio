//! Where a session stands among those who wait for each other. `culprit-checks` decides who belongs together and where a
//! chain ends.
use crate::activity::{ActivityPoint, ActivityWaitOwner};
use culprit_model::{
    ActivityKey, OriginalDigest,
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

/// What the polls found out about those who wait, if none of them knew for whom when their incident opened. A later poll
/// recognizes them by it, whoever of them waits then.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SeenQueue {
    /// Whom they waited for, as the first poll that knew it says.
    pub head: Option<WaitHead>,
    /// What the server calls the lock that the last poll saw them wait for. It's only compared. The name can have a hash of
    /// the locked value.
    pub lock_digest: Option<OriginalDigest>,
    /// So far the server only counted those who wait, so nobody knows who of them was there.
    pub only_counted: bool,
}

impl SeenQueue {
    pub fn is_valid(&self) -> bool {
        (self.only_counted != (self.head.is_some() || self.lock_digest.is_some()))
            && self.head.as_ref().is_none_or(WaitHead::is_valid)
            && self.lock_digest.as_ref().is_none_or(OriginalDigest::can_be_opened)
    }

    /// Only the collector recognizes a lock, and it has the originals. Whoever has this digest can try values for the locked
    /// row until one fits.
    pub fn for_everybody(&self) -> Self {
        let Self { head, lock_digest, only_counted } = self;
        let lock_digest = lock_digest.as_ref().map(|_| OriginalDigest::withheld());
        Self { head: head.clone(), lock_digest, only_counted: *only_counted }
    }

    /// A poll can find out for whom they wait, but none of them takes it back. The lock can change only with a new poll.
    pub fn may_become(&self, next: &Self, seen_again: bool) -> bool {
        (seen_again || self == next) && self.head.as_ref().is_none_or(|head| next.head.as_ref() == Some(head))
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;

    fn session(id: &str, generation: Option<&str>) -> ActivityWaitOwner {
        ActivityWaitOwner::Session { id: id.into(), generation: generation.map(Into::into) }
    }

    fn head(owner: ActivityWaitOwner, transaction: Option<&str>) -> WaitHead {
        WaitHead { owner, transaction: transaction.map(Into::into) }
    }

    /// Another session can get the same number later. With a transaction, such a name would look like a proven one.
    #[test]
    fn a_session_with_only_its_number_has_no_transaction() {
        assert!(head(session("42", Some("g1")), Some("7")).is_valid());
        assert!(head(session("42", None), None).is_valid());
        assert!(!head(session("42", None), Some("7")).is_valid());
        assert!(!head(session("", Some("g1")), None).is_valid());
        assert!(!head(session("42", Some("g1")), Some("")).is_valid());
        let key = |id: &str| {
            let session = NativeActivityIdentity { id: id.into(), generation: "g1".into() };
            ActivityKey { session, request: None, transaction: None }
        };
        let known = head(session("42", Some("g1")), None);
        assert!(known.is_session_of(&key("42")) && !known.is_session_of(&key("43")));
    }

    /// The next poll recognizes the queue by this. Without it, two queues would go on in one incident.
    #[test]
    fn a_queue_is_either_only_counted_or_known_by_somebody_or_by_its_lock() {
        let known = || Some(head(session("42", Some("g1")), None));
        let lock = || Some(OriginalDigest::from("a".repeat(64)));
        let queue = |head, lock_digest, only_counted| SeenQueue { head, lock_digest, only_counted };
        for right in [queue(known(), None, false), queue(None, lock(), false), queue(None, None, true)] {
            assert!(right.is_valid(), "{right:?}");
        }
        for wrong in [
            queue(None, None, false),
            queue(known(), None, true),
            queue(None, lock(), true),
            queue(Some(head(session("", None), None)), None, false),
            queue(None, Some(OriginalDigest::from("a".repeat(63))), false),
        ] {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
        assert!(queue(known(), lock(), false).for_everybody().is_valid());
    }

    /// The incident names the blocker. A later poll may find one, but not put another in its place.
    #[test]
    fn nobody_takes_back_whom_a_queue_waits_for() {
        let queue = |head, lock: Option<char>| SeenQueue {
            head,
            lock_digest: lock.map(|lock| OriginalDigest::from(lock.to_string().repeat(64))),
            only_counted: false,
        };
        let (one, other) = (head(session("42", Some("g1")), None), head(session("43", Some("g1")), None));
        let nobody_yet = queue(None, Some('a'));
        assert!(nobody_yet.may_become(&queue(Some(one.clone()), Some('a')), true));
        assert!(!nobody_yet.may_become(&queue(Some(one.clone()), Some('a')), false), "only a poll finds it out");
        let known = queue(Some(one.clone()), Some('a'));
        assert!(known.may_become(&known, false) && known.may_become(&queue(Some(one), Some('b')), true));
        assert!(!known.may_become(&nobody_yet, true));
        assert!(!known.may_become(&queue(Some(other), Some('a')), true));
    }
}
