//! Room for everything the collector still has to write, so whatever the queue holds can always be finished, archived
//! and removed. Diagnoses run one after the other, and so do analyses. The archive frees one before the next is
//! written, so room for one of each is enough, however many wait.

use super::{
    CAPTURE_ALLOWANCE, MAX_REQUEST_BYTES,
    records::{connection_control, diagnostics, queue},
    repository::{self, JournalRead},
};
use culprit_model::Result;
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
    const fn and(self, other: Self) -> Self {
        self.and_each(1, other)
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
const DIAGNOSIS: Space = WRITTEN_DIAGNOSIS.and(Space { captures: 0, bytes: diagnostics::MAX_HISTORY_BYTES as u64 });
/// The last checkpoint of a database stays after its diagnosis has left.
const CHECKPOINT: Space = Space { captures: 0, bytes: diagnostics::MAX_CHECKPOINT_BYTES as u64 };
const ANALYSIS: Space = Space::capture((MAX_DERIVED_OUTPUT_BYTES + MAX_REQUEST_BYTES) as u64 + CAPTURE_ALLOWANCE);

/// What wants a slot. None may use the room of those named before it, so the work that lets the most captures leave
/// is never the work that waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Entrant {
    Record,
    /// It leaves as soon as the archive has it. A diagnosis stays until its own analysis is written, so that comes first.
    Analysis,
    Diagnosis,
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

/// One reading of the queue: what it holds, and what it still owes.
#[derive(Clone, Debug)]
pub struct QueueRoom {
    limits: OutboxLimits,
    used: Space,
    records: u32,
    /// Databases with a sample that still waits for its diagnosis.
    undiagnosed: u32,
    analysis: Option<queue::Backlog>,
    poll: Space,
}
impl QueueRoom {
    /// `poll` is the largest poll in the schedule.
    pub fn read(conn: &JournalRead<'_>, limits: &OutboxLimits, controller: u32, poll: Option<Space>) -> Result<Self> {
        Ok(Self {
            limits: limits.clone(),
            used: repository::used(conn)?,
            records: connection_control::pending_count(conn)?,
            undiagnosed: diagnostics::waiting_connections(conn, controller)?,
            analysis: queue::waiting(conn)?,
            poll: poll.map(|poll| poll.and(RECORD)).unwrap_or_default(),
        })
    }

    /// The error names the limit that ran out.
    pub fn admit(
        &self,
        entrant: Entrant,
        collection: TelemetryCollection<impl SnapshotStreams>,
        need: Space,
    ) -> Result<()> {
        // The request of a diagnosis names only the files. Its update and checkpoint come on top.
        self.fits(entrant, if entrant == Entrant::Diagnosis { WRITTEN_DIAGNOSIS } else { need })?;
        self.analysis.as_ref().map_or(Ok(()), |analysis| analysis.admit(collection))
    }

    /// Whether a diagnosis may start. Ask before it holds anything, so that one that waits keeps no capture from leaving.
    pub fn admit_diagnosis(&self) -> Result<()> {
        self.fits(Entrant::Diagnosis, DIAGNOSIS)
    }

    /// Whether an empty queue would take this. If not, waiting for room would never end.
    pub fn could_admit(&self, entrant: Entrant, need: Space) -> bool {
        Self { used: Space::default(), records: 0, undiagnosed: 0, ..self.clone() }.fits(entrant, need).is_ok()
    }

    fn fits(&self, entrant: Entrant, need: Space) -> Result<()> {
        let mut total = self.used.and(need);
        if entrant > Entrant::Record {
            total = total.and_each(self.records, RECORD);
        }
        if entrant > Entrant::Analysis && self.analysis.is_some() {
            total = total.and(ANALYSIS);
        }
        let collected = entrant >= Entrant::Poll;
        if entrant > Entrant::Diagnosis && (collected || self.undiagnosed > 0) {
            total = total.and(DIAGNOSIS).and_each(self.undiagnosed, CHECKPOINT);
        }
        if collected {
            total = total.and(RECORD);
        }
        if entrant == Entrant::Background {
            total = total.and(self.poll);
        }
        repository::require_room(&self.limits, Some(total.captures), Some(total.bytes))
    }
}

#[cfg(test)]
mod tests;
