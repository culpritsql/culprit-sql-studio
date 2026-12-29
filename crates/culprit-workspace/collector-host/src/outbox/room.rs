//! Room for everything the collector still has to write, so whatever the queue holds can always be finished, archived
//! and removed. Diagnoses run one after the other, and so do analyses. The archive frees one before the next is
//! written, so room for one of each is enough, however many wait.

use super::{
    CAPTURE_ALLOWANCE, MAX_REQUEST_BYTES,
    records::{connection_control, diagnostics, queue, registration::MAX_SYNTHESIS_PLAN_BYTES},
    repository::{self, JournalRead},
};
use culprit_model::{Result, error_detail::OutboxProblem, locate_error};
use culprit_protocol::{
    CollectionBudget, MAX_DERIVED_OUTPUT_BYTES, OutboxLimits, SnapshotStreams, TelemetryCollection,
    connection_control::MAX_CONNECTION_CONTROL_BYTES,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Space {
    pub captures: u32,
    pub bytes: u64,
}
impl Space {
    pub const fn capture(bytes: u64) -> Self {
        Self { captures: 1, bytes }
    }
    /// The most that a read may need: its budget, its artifacts and its request.
    pub fn for_read(budget: &CollectionBudget) -> Self {
        Self::capture(u64::from(budget.total_bytes) + CAPTURE_ALLOWANCE + MAX_REQUEST_BYTES as u64)
    }
    pub(super) const fn and(self, other: Self) -> Self {
        self.and_each(1, other)
    }
    pub(super) const fn without(self, other: Self) -> Self {
        Self { captures: self.captures.saturating_sub(other.captures), bytes: self.bytes.saturating_sub(other.bytes) }
    }
    fn or_more(self, other: Self) -> Self {
        Self { captures: self.captures.max(other.captures), bytes: self.bytes.max(other.bytes) }
    }
    pub(super) const fn fits_in(self, room: Self) -> bool {
        self.captures <= room.captures && self.bytes <= room.bytes
    }
    // A sum that overflows is over every limit, which is what the caller has to learn.
    const fn and_each(self, count: u32, other: Self) -> Self {
        Self {
            captures: self.captures.saturating_add(other.captures.saturating_mul(count)),
            bytes: self.bytes.saturating_add(other.bytes.saturating_mul(count as u64)),
        }
    }
}

pub const RECORD_REQUEST_BYTES: usize = 4096;
/// The text of a record is in the journal until the record itself is written.
pub const RECORD_METADATA_BYTES: usize = MAX_CONNECTION_CONTROL_BYTES + RECORD_REQUEST_BYTES;
const RECORD: Space = Space::capture(
    (MAX_CONNECTION_CONTROL_BYTES + RECORD_REQUEST_BYTES + RECORD_METADATA_BYTES) as u64 + CAPTURE_ALLOWANCE,
);
/// Until a diagnosis is archived, the journal also holds its update, for a replay, and its checkpoint.
pub const WRITTEN_DIAGNOSIS: Space = Space::capture(
    (diagnostics::MAX_DIAGNOSIS_BYTES
        + diagnostics::MAX_UPDATE_BYTES
        + diagnostics::MAX_CHECKPOINT_BYTES
        + MAX_REQUEST_BYTES) as u64
        + CAPTURE_ALLOWANCE,
);
/// Earlier incidents that only the archive still has are copied here before the diagnosis is written.
pub const DIAGNOSIS: Space = WRITTEN_DIAGNOSIS.and(Space { captures: 0, bytes: diagnostics::MAX_HISTORY_BYTES as u64 });
/// The last checkpoint of a database stays after its diagnosis has left.
const CHECKPOINT: Space = Space { captures: 0, bytes: diagnostics::MAX_CHECKPOINT_BYTES as u64 };
/// Its plan is in the journal until its output is written.
const ANALYSIS: Space = Space::capture(
    (MAX_DERIVED_OUTPUT_BYTES + MAX_SYNTHESIS_PLAN_BYTES + MAX_REQUEST_BYTES) as u64 + CAPTURE_ALLOWANCE,
);

/// What wants a slot. None may use the room of those named before it, so the work that lets the most captures leave
/// is never the work that waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Entrant {
    Record,
    /// It leaves as soon as the archive has it. A diagnosis stays until its own analysis is written, so that comes first.
    Analysis,
    Diagnosis,
    /// A sample that comes back from the archive. It stays until its diagnosis is archived, so it leaves room for that.
    Restored,
    /// A read outside the collector's schedule. It owes no record.
    Manual,
    /// A scheduled poll that finds incidents.
    Poll,
    /// Any other read of the collector. It also leaves room for one poll.
    Background,
}
impl Entrant {
    pub fn collected(collection: TelemetryCollection<impl SnapshotStreams>) -> Self {
        match collection {
            TelemetryCollection::Activity | TelemetryCollection::DeadlockHistory => Self::Poll,
            _ => Self::Background,
        }
    }
    pub fn local(collection: TelemetryCollection<impl SnapshotStreams>) -> Self {
        match collection {
            TelemetryCollection::CollectorConnections => Self::Record,
            TelemetryCollection::Diagnostics => Self::Diagnosis,
            TelemetryCollection::DerivedDiagnosis => Self::Analysis,
            _ => Self::Manual,
        }
    }
}

/// What the queue keeps free beside the work that it holds.
#[derive(Clone, Copy, Debug, Default)]
pub struct Kept {
    /// For the largest poll in the schedule. Every other read leaves room for one.
    pub poll: Option<Space>,
    /// For a sample that only the archive has. The newer ones of its database can't leave before it was diagnosed, so
    /// without this room none of them ever would.
    pub returning: Option<Space>,
}

/// What the journal says about the queue. Counting it reads every row of every record store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contents {
    used: Space,
    records: u32,
    undiagnosed: u32,
    analyses: bool,
}
impl Contents {
    pub fn count(conn: &JournalRead<'_>, controller: u32) -> Result<Self> {
        Ok(Self {
            used: repository::used(conn)?,
            records: connection_control::pending_count(conn)?,
            undiagnosed: diagnostics::waiting_connections(conn, controller)?,
            analyses: queue::registration(conn)?.is_some(),
        })
    }
}

/// One reading of the queue: what it holds, and what it still owes.
#[derive(Clone, Debug)]
pub struct QueueRoom {
    limits: OutboxLimits,
    used: Space,
    records: u32,
    /// Databases with a sample that still waits for its diagnosis.
    undiagnosed: u32,
    /// Whether this queue analyses what it holds.
    analyses: bool,
    poll: Space,
    returning: Space,
}
impl QueueRoom {
    pub fn read(conn: &JournalRead<'_>, limits: &OutboxLimits, controller: u32, kept: Kept) -> Result<Self> {
        Ok(Self::of(Contents::count(conn, controller)?, limits, kept))
    }

    pub fn of(contents: Contents, limits: &OutboxLimits, kept: Kept) -> Self {
        let Contents { used, records, undiagnosed, analyses } = contents;
        Self {
            limits: limits.clone(),
            used,
            records,
            undiagnosed,
            analyses,
            poll: kept.poll.map(|poll| poll.and(RECORD)).unwrap_or_default(),
            returning: kept.returning.unwrap_or_default(),
        }
    }

    /// The error names the limit that ran out.
    pub fn admit(&self, entrant: Entrant, need: Space) -> Result<()> {
        // The request of a diagnosis names only the files. Its update and checkpoint come on top.
        self.fits(entrant, if entrant == Entrant::Diagnosis { WRITTEN_DIAGNOSIS } else { need })
    }

    /// Whether a diagnosis may start. Ask before it holds anything, so that one that waits keeps no capture from leaving.
    pub fn admit_diagnosis(&self) -> Result<()> {
        self.fits(Entrant::Diagnosis, DIAGNOSIS)
    }

    /// Whether an empty queue would take this. If not, waiting for room would never end.
    pub fn could_admit(&self, entrant: Entrant, need: Space) -> bool {
        self.holding(Space::default()).fits(entrant, need).is_ok()
    }

    /// Whether these reads go on while a capture of theirs is set aside, however large it is. A damaged capture stays until
    /// somebody discards it. Limits that are too low for that are a mistake in the configuration, and a read that waits for
    /// room would hide it.
    pub fn require_reads(&self, reads: impl IntoIterator<Item = (Entrant, Space)>) -> Result<()> {
        let least = reads.into_iter().map(|(entrant, need)| self.holding(need).total(entrant, need));
        let least = least.reduce(Space::or_more).unwrap_or_default();
        if repository::require_room(&self.limits, Some(least.captures), Some(least.bytes)).is_ok() {
            return Ok(());
        }
        let error = OutboxProblem::InvalidLimits.error().with_message(culprit_model::t!(
            "outbox.limits.no_room_to_read",
            captures = culprit_model::format::count(f64::from(least.captures)),
            bytes = culprit_model::format::bytes(least.bytes as f64)
        ));
        Err(locate_error!(error, "outbox.limits.hold_every_read"))
    }

    /// This queue with nothing in it but captures that wait for nobody.
    fn holding(&self, used: Space) -> Self {
        Self { used, records: 0, undiagnosed: 0, returning: Space::default(), ..self.clone() }
    }

    /// Whether as much again would still fit. Only then the queue keeps more than its unfinished work needs.
    pub fn is_ample(&self) -> bool {
        self.fits(Entrant::Background, self.used).is_ok()
    }

    /// The same once these captures have left.
    pub fn is_ample_without(&self, leaving: Space) -> bool {
        Self { used: self.used.without(leaving), ..self.clone() }.is_ample()
    }

    /// Whether these limits still let the queue finish what it holds. Everything else leaves as soon as the archive has
    /// it, but a sample stays until its diagnosis is written. Without room for that, nothing would ever leave.
    pub fn require_finishable(conn: &JournalRead<'_>, limits: &OutboxLimits, controller: u32) -> Result<()> {
        let least =
            Self::read(conn, limits, controller, Kept::default())?.to_finish(repository::held_for_diagnoses(conn)?);
        if repository::require_room(limits, Some(least.captures), Some(least.bytes)).is_ok() {
            return Ok(());
        }
        let error = OutboxProblem::InvalidLimits.error().with_message(culprit_model::t!(
            "outbox.limits.no_room_to_finish",
            captures = culprit_model::format::count(f64::from(least.captures)),
            bytes = culprit_model::format::bytes(least.bytes as f64)
        ));
        Err(locate_error!(error, "outbox.limits.finish_the_queue"))
    }

    /// What is taken while the next of these is finished.
    fn to_finish(&self, held: Space) -> Space {
        let room = Self { used: held, records: 0, ..self.clone() };
        match (self.undiagnosed, self.analyses && held.captures > 0) {
            (0, false) => held,
            (0, true) => room.total(Entrant::Analysis, ANALYSIS),
            _ => room.total(Entrant::Diagnosis, DIAGNOSIS),
        }
    }

    fn fits(&self, entrant: Entrant, need: Space) -> Result<()> {
        let total = self.total(entrant, need);
        repository::require_room(&self.limits, Some(total.captures), Some(total.bytes))
    }

    /// What is taken once this is in and everything before it is done.
    fn total(&self, entrant: Entrant, need: Space) -> Space {
        let mut total = self.used.and(need);
        if entrant > Entrant::Record {
            total = total.and_each(self.records, RECORD);
        }
        if entrant > Entrant::Analysis && self.analyses {
            total = total.and(ANALYSIS);
        }
        if entrant > Entrant::Restored {
            total = total.and(self.returning);
        }
        let collected = entrant >= Entrant::Poll;
        // Every other one leaves a sample that a diagnosis has to follow.
        if entrant > Entrant::Diagnosis && (entrant != Entrant::Manual || self.undiagnosed > 0) {
            total = total.and(DIAGNOSIS).and_each(self.undiagnosed, CHECKPOINT);
        }
        if collected {
            total = total.and(RECORD);
        }
        if entrant == Entrant::Background {
            total = total.and(self.poll);
        }
        total
    }
}

#[cfg(test)]
mod tests;
