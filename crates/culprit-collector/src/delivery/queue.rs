//! Hands each free place of the worker the next range. A range that has a place isn't handed out again, so its steps
//! never overlap.
use super::driver::DeliveryPolicy;
use super::journal::{DeliveryJournal, DueRange};
use super::operation::{MAX_BACKOFF_MS, asked_to_wait, retry_delay_ms};
use super::worker::LOOK_AGAIN;
use culprit_evidence::delivery::contract::MAX_MANIFEST_BYTES;
use culprit_model::Result;
use culprit_protocol::{DeliveryEntry, DeliveryPhase};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

/// Most steps wait for the warehouse or the recovery store, so ranges take them side by side.
pub(super) const PLACES: usize = 8;
/// Large enough that a busy worker rarely asks the journal, and small enough that nothing waits long behind it.
const WORK_PAGE: u32 = 32;
/// Of the saved manifests whose ranges have a place, and of what the archive works on. A manifest takes about as much in
/// memory as it does on disk, and twice that while it is read, so all places together stay below 128 MiB.
const MAX_HELD_BYTES: u64 = 2 * MAX_MANIFEST_BYTES as u64;
/// Smaller ranges go past one that doesn't fit for this long. Then nothing gets a place before it.
const MAX_PASSED: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Queue {
    /// Handed out before the journal is asked again, so the newest and the longest waiting both get their share.
    due: VecDeque<DueRange>,
    /// The next one that is too large for the room that is left, and since when it has been passed.
    passed: Option<(DueRange, Instant)>,
    held: Arc<Mutex<Held>>,
    /// Until when a range isn't looked at, because the journal couldn't save its last step.
    unsaved: BTreeMap<String, i64>,
    pub quiet_until: Option<Instant>,
    nothing: Option<NothingDue>,
    pub failed_turns: u32,
    slowed_until: Option<Instant>,
    refusals: u32,
}
/// What the journal said when no range was due.
struct NothingDue {
    written: u64,
    next: Option<i64>,
    seen: Instant,
}
#[derive(Default)]
struct Held {
    ranges: BTreeMap<String, u64>,
    archive: u64,
    returned: bool,
}
impl Held {
    fn bytes(&self) -> u64 {
        self.ranges.values().sum::<u64>().saturating_add(self.archive)
    }
}
/// The archive counts against the same limit, so both together don't take more.
#[derive(Clone)]
pub(super) struct SharedRoom(Arc<Mutex<Held>>);
impl SharedRoom {
    pub fn for_group(&self) -> GroupRoom {
        GroupRoom { held: self.0.clone(), manifests: 0, payloads: 0 }
    }
}
/// What one group of the archive takes, until it is dropped.
pub(super) struct GroupRoom {
    held: Arc<Mutex<Held>>,
    manifests: u64,
    payloads: u64,
}
impl GroupRoom {
    /// The first of a group always gets in, or a large one would never leave. Payloads don't stay in memory, but large
    /// ones share the connection, and each has only so much time.
    pub fn take(&mut self, manifest: u64, payloads: u64) -> bool {
        let mut held = lock(&self.held);
        let too_much = |sum: u64, more: u64| sum.saturating_add(more) > MAX_HELD_BYTES;
        if self.manifests > 0 && (too_much(held.bytes(), manifest) || too_much(self.payloads, payloads)) {
            return false;
        }
        self.manifests = self.manifests.saturating_add(manifest);
        self.payloads = self.payloads.saturating_add(payloads);
        held.archive = held.archive.saturating_add(manifest);
        true
    }
}
impl Drop for GroupRoom {
    fn drop(&mut self) {
        let mut held = lock(&self.held);
        held.archive = held.archive.saturating_sub(self.manifests);
    }
}
/// Dropping it frees the place, also when its step ends halfway.
pub(super) struct Place {
    pub range: DueRange,
    held: Arc<Mutex<Held>>,
}
impl Drop for Place {
    fn drop(&mut self) {
        let mut held = lock(&self.held);
        held.ranges.remove(&self.range.entry.range_id);
        held.returned = true;
    }
}
fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Queue {
    pub fn room(&self) -> SharedRoom {
        SharedRoom(self.held.clone())
    }
    pub async fn look(&mut self, journal: &DeliveryJournal, now: i64) -> Result<()> {
        let mut taken: Vec<_> = lock(&self.held).ranges.keys().cloned().collect();
        taken.extend(self.passed.iter().map(|(range, _)| range.entry.range_id.clone()));
        self.unsaved.retain(|_, until| *until > now);
        taken.extend(self.unsaved.keys().cloned());
        let (written, seen) = (journal.written(), Instant::now());
        let still_nothing = |nothing: &mut NothingDue| {
            nothing.written == written
                && nothing.next.is_none_or(|next| now < next)
                && nothing.seen.elapsed() < LOOK_AGAIN
        };
        if self.nothing.as_mut().is_some_and(still_nothing) {
            return Ok(());
        }
        self.due = journal.due(now, WORK_PAGE, taken).await?.into();
        self.nothing = None;
        // The next time is also that of a range with a place. As long as one is due, every turn asks again.
        if self.due.is_empty() {
            self.nothing = Some(NothingDue { written, next: journal.next_due().await?, seen });
        }
        Ok(())
    }
    pub fn take(&mut self) -> Option<Place> {
        let mut held = lock(&self.held);
        let bytes = held.bytes();
        let alone = held.ranges.is_empty();
        let fits = |range: &DueRange| alone || bytes.saturating_add(range.manifest_bytes) <= MAX_HELD_BYTES;
        if self.passed.is_none() {
            let too_large = self.due.iter().enumerate().filter(|(_, range)| !fits(range));
            let longest = too_large.min_by_key(|(_, range)| range.due_at_ms).map(|(index, _)| index);
            self.passed = longest.and_then(|index| self.due.remove(index)).map(|range| (range, Instant::now()));
        }
        let range = match self.passed.take_if(|(range, _)| fits(range)) {
            Some((range, _)) => range,
            None if self.passed.as_ref().is_some_and(|(_, since)| since.elapsed() >= MAX_PASSED) => return None,
            None => {
                let next = self.due.iter().position(fits)?;
                self.due.remove(next)?
            }
        };
        held.ranges.insert(range.entry.range_id.clone(), range.manifest_bytes);
        Some(Place { range, held: self.held.clone() })
    }
    /// Nothing was due a moment ago, and no range has had a step since.
    pub fn is_quiet(&mut self) -> bool {
        let returned = std::mem::take(&mut lock(&self.held).returned);
        if returned && self.failed_turns == 0 {
            self.quiet_until = None;
        }
        self.quiet_until.is_some_and(|until| Instant::now() < until)
    }
    pub fn is_slowed(&self) -> bool {
        self.slowed_until.is_some_and(|until| Instant::now() < until)
    }
    /// One refusal for too many requests slows all places. Otherwise each of them would go on asking.
    pub fn heed(&mut self, range_id: &str, result: &Result<DeliveryEntry>, now: i64, policy: DeliveryPolicy) {
        match result {
            Err(error) if asked_to_wait(error) => {
                // The calls that were already open are refused for the same reason, so they count once.
                if !self.is_slowed() {
                    self.refusals = self.refusals.saturating_add(1);
                }
                let delay = retry_delay_ms("places", self.refusals, policy.retry_delay_ms, error);
                let delay = Duration::from_millis(delay.clamp(0, MAX_BACKOFF_MS.into()) as u64);
                self.slowed_until = self.slowed_until.max(Some(Instant::now() + delay));
            }
            // The step may not have been saved, so the row can still say that the range is due.
            Err(_) => {
                self.unsaved.insert(range_id.into(), now.saturating_add(policy.retry_delay_ms.into()));
            }
            // The step before the first transfer asks nobody.
            Ok(entry) if !self.is_slowed() && entry.phase != DeliveryPhase::DispatchPending => self.refusals = 0,
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests;
