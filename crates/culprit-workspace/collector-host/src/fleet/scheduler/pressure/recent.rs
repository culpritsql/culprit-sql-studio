//! A source can see more shortages than the one that refused its read. Remember those only
//! until the next sample is due. They never authorize work, count as failures or survive restart.
use super::{AskedRead, BTreeMap, Cause, Duration, LoadCheck, OutcomeKind, RESOURCE_GAP, cause};

#[derive(Clone, Default)]
pub(super) struct RecentShortages {
    expires: BTreeMap<Cause, Duration>,
}

impl RecentShortages {
    pub(super) fn observe(&mut self, kind: OutcomeKind, checked: &LoadCheck, target: &str, now: Duration) {
        self.expires.retain(|_, until| *until > now);
        match kind {
            OutcomeKind::Complete => {
                for low in &checked.passed {
                    if let Some(key) = cause(target, low.scope, Some(low.resource)) {
                        self.expires.remove(&key);
                    }
                }
            }
            OutcomeKind::Pressure => {}
            _ => return,
        }
        for high in &checked.high {
            let (Some(load), Some(age)) = (high.load(), high.sample_age_seconds) else { continue };
            if checked.refused_by.is_some_and(|by| by.scope == load.scope && by.resource == Some(load.resource)) {
                // The normal refusal owns its backoff, retry and recovery.
                continue;
            }
            let Some(key) = cause(target, load.scope, Some(load.resource)) else { continue };
            let remaining = RESOURCE_GAP.saturating_sub(Duration::from_secs(u64::from(age)));
            if !remaining.is_zero() {
                let until = now.saturating_add(remaining);
                self.expires.entry(key).and_modify(|previous| *previous = (*previous).max(until)).or_insert(until);
            }
        }
    }

    /// Keep incident polls on their own clock. Each source still checks before optional work.
    pub(super) fn until(&self, read: AskedRead<'_>) -> Duration {
        if read.is_poll || !read.has_check {
            return Duration::ZERO;
        }
        self.expires.iter().filter(|(key, _)| read.waits_for(key)).map(|(_, until)| *until).max().unwrap_or_default()
    }
}
