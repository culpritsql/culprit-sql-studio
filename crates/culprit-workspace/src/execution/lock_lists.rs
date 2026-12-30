//! The locks that Live names for the sessions that wait.
//!
//! To list them can cost a server more than all the rest of Live, because some servers go through every lock that somebody holds. So
//! a source rests after each list for as long as after any other read, and until then Live shows the last one. A session still waits
//! for the same lock as long as it's in the same wait.
use super::live_evidence::about_missing_locks;
use culprit_admission::rest_after;
use culprit_core::{ListedLocks, LockWait};
use culprit_model::{
    Profile,
    error::Result,
    i18n::{MessageValue, ReportText},
    message,
    profile::ClassifiedLockKind,
};
use culprit_protocol::{Session, read_metrics::ReadCost};
use std::{collections::BTreeMap, sync::Mutex, time::Duration};
use tokio::time::Instant;

/// Nobody waits longer than this for the lock of a new wait.
const LONGEST_REST: Duration = Duration::from_secs(60);

/// The last list of each source that still rests, by the revision of its route.
#[derive(Default)]
pub(crate) struct LockLists(Mutex<BTreeMap<String, Listed>>);

struct Listed {
    began: Instant,
    rests_until: Instant,
    /// When Live read the sessions that this list belongs to.
    taken_at: String,
    /// It came during the rest after another list. The next one waits.
    early: bool,
    /// A list that failed cost the server something too.
    locks: Result<Vec<LockWait>>,
}

/// Why Live looks at a server.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// Somebody asked for it, so it never shows an earlier list.
    Asked,
    /// The view goes on by itself.
    Refresh,
}

/// What Live shows while the source rests. The note says from when the locks are, or why there are none.
pub(super) struct LastList {
    pub locks: Vec<LockWait>,
    pub note: ReportText,
}

/// A server doesn't say what a list cost that it didn't finish. It can have worked all the time on it.
fn cost_of_failure(took: Duration) -> ReadCost {
    ReadCost { cpu_ms: Some(u64::try_from(took.as_millis()).unwrap_or(u64::MAX)), ..ReadCost::default() }
}

fn waiting(sessions: &[Session]) -> impl Iterator<Item = &Session> {
    sessions.iter().filter(|session| session.blocked_by.is_some())
}

/// Such a wait makes everybody else wait who needs the object, so its name can't wait for the end of the rest.
fn waits_for_a_definition(profile: &Profile, session: &Session) -> bool {
    let kind = profile.classify_blocking_lock(session.wait.as_deref(), None, None);
    matches!(kind, Some(ClassifiedLockKind::SchemaChange | ClassifiedLockKind::SchemaStability))
}

impl Listed {
    /// Whether the session is still in the wait that it was in when the list was read. If its server doesn't say how long it
    /// waits, nobody knows that.
    fn knows(&self, session: &Session, now: Instant) -> bool {
        let waited = session.wait_ms.and_then(|ms| Duration::try_from_secs_f64(ms / 1_000.0).ok());
        waited.is_some_and(|waited| waited >= now.saturating_duration_since(self.began))
    }
}

impl LockLists {
    /// The last list, if the source still rests from it. One new wait for a definition is reason enough to list them once more.
    pub(super) fn last(
        &self,
        look: Look,
        route: &str,
        profile: &Profile,
        sessions: &[Session],
        now: Instant,
    ) -> Option<LastList> {
        if look == Look::Asked {
            return None;
        }
        let mut lists = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        lists.retain(|_, listed| now < listed.rests_until);
        let listed = lists.get(route)?;
        let is_new = |session: &&Session| !listed.knows(session, now);
        if !listed.early && waiting(sessions).filter(is_new).any(|session| waits_for_a_definition(profile, session)) {
            return None;
        }
        let rest = listed.rests_until.saturating_duration_since(now).as_secs_f64() * 1_000.0;
        let rest = MessageValue::Duration(rest);
        let locks = match &listed.locks {
            Ok(locks) => locks,
            Err(error) => {
                let why = about_missing_locks(error);
                let note = message!("engine.execution.missing_locks", rest = rest, why = why);
                return Some(LastList { locks: Vec::new(), note: note.into() });
            }
        };
        let known = |lock: &&LockWait| {
            waiting(sessions).any(|session| session.id == lock.session && listed.knows(session, now))
        };
        let at = MessageValue::Timestamp(listed.taken_at.clone());
        let note = message!("engine.execution.earlier_locks", at = at, rest = rest);
        Some(LastList { locks: locks.iter().filter(known).cloned().collect(), note: note.into() })
    }

    /// Keeps what a list said that was asked for at `began` and is there `now`.
    pub(super) fn keep(
        &self,
        look: Look,
        route: &str,
        taken_at: &str,
        listed: Result<ListedLocks>,
        (began, now): (Instant, Instant),
    ) -> Result<Vec<LockWait>> {
        let took = now.saturating_duration_since(began);
        let cost = listed.as_ref().map_or_else(|_| cost_of_failure(took), |listed| listed.cost);
        let (rest, _) = rest_after(took, cost);
        let locks = listed.map(|listed| listed.waits);
        let mut lists = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let early = look == Look::Refresh && lists.get(route).is_some_and(|before| began < before.rests_until);
        let kept = Listed {
            began,
            rests_until: now + rest.min(LONGEST_REST),
            taken_at: taken_at.into(),
            early,
            locks: locks.clone(),
        };
        lists.insert(route.into(), kept);
        locks
    }
}

#[cfg(test)]
mod tests;
