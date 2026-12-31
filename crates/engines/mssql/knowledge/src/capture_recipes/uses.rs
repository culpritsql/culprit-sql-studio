//! What a read uses at most of each resource that a limit measures, as its row says it.
//!
//! A row says what was measured. `measured_cost.json` holds the numbers, and a row that claims less fails its test. A read
//! that nobody has measured counts as using everything, so every limit stops it. Its row says why, and it isn't in that file.
use culprit_protocol::recipes::ReadUse;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Most {
    AtMost(u32),
    /// Nothing, as its SQL shows. Only for a read that can't be measured, because no server that answers it can be set up
    /// for that.
    StatedNone {
        reason: &'static str,
    },
    Unmeasured,
}

/// Every read uses the processor and the memory of its server, so a row can't say that it uses none of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uses {
    /// At the same time.
    pub workers: Most,
    /// The larger number of disk pages observed on cold and repeated runs.
    pub data_reads: Most,
    /// Bytes for the log of the database that it asks. What it keeps in a table variable goes to the log of tempdb.
    pub log_writes: Most,
    /// KB that one of its statements asks for before it starts.
    pub memory_grants: Most,
    /// Why the collector asks it although the processor is busy. The user decided this for one read.
    pub at_high_cpu: Option<&'static str>,
    /// Why the collector asks it although the disk is busy with reads, for one that reads a few pages. Everything else that
    /// reads any waits.
    pub at_busy_disk: Option<&'static str>,
}

/// A read can't do without a worker for its short time. Only a second one makes a shortage worse.
const OWN_WORKER: u32 = 1;

impl Uses {
    pub const UNMEASURED: Self = Self {
        workers: Most::Unmeasured,
        data_reads: Most::Unmeasured,
        log_writes: Most::Unmeasured,
        memory_grants: Most::Unmeasured,
        at_high_cpu: None,
        at_busy_disk: None,
    };

    /// Which of these resources the read adds to, as far as somebody has to wait for that.
    pub fn added(self) -> ReadUse {
        ReadUse {
            workers: self.workers.is_above(OWN_WORKER),
            data_reads: self.data_reads.is_above(0) && self.at_busy_disk.is_none(),
            log_writes: self.log_writes.is_above(0),
            memory_grants: self.memory_grants.is_above(0),
            may_run_at_high_cpu: self.at_high_cpu.is_some(),
        }
    }
}

impl Most {
    fn is_above(self, free: u32) -> bool {
        match self {
            Self::AtMost(most) => most > free,
            Self::StatedNone { .. } => false,
            Self::Unmeasured => true,
        }
    }
}

impl super::CaptureRead {
    /// Everything that the read can send, also to prove who owns it and to check the load.
    pub fn every_statement(&self) -> culprit_model::Result<Vec<String>> {
        use super::CaptureLimit::{Inclusive, List, Source};
        let (Source(bound) | List(bound) | Inclusive(bound)) = self.limit;
        self.sql.templates(&bound(&culprit_protocol::CollectionBudget::upper_limits()))
    }
}

#[cfg(any(test, feature = "native-test-support"))]
impl super::CaptureRead {
    pub fn statements(&self) -> Vec<String> {
        self.every_statement().unwrap()
    }

    /// What `measured_cost.json` calls these statements, so numbers of others don't count as theirs.
    pub fn fingerprint(&self) -> String {
        culprit_protocol::declared_read_fingerprint(&[], &[], self.statements().iter().map(String::as_str))
    }
}

#[cfg(test)]
mod tests;
