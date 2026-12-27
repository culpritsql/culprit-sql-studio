//! Classify a saved history before applying presentation limits. Repeating an original
//! keeps its first position. A contradiction withdraws it even beyond the display limit.
use std::collections::{HashMap, hash_map::Entry};

use culprit_model::{
    CaptureIdentity, GrammarProfile, Result,
    error_detail::{CollectionStop, DeliveryProblem},
    i18n::Message,
};

use crate::{DatasetFields, StateSnapshotDescription};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A saved family retains complete original evidence, or the reason why it is missing.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum RecordedRead<Read> {
    Captured { read: Box<Read> },
    Unavailable { reason: culprit_model::i18n::Message },
}

/// Bounded saved attachments do not change the Outbox/store retention or native collection limits.
pub const MAX_RECORDED_OPERATIONAL_READS: usize = 32;

/// A historical record has a stable original identity and a validation policy
/// for appending it. A metadata summary has no authority to open a native read.
pub trait SavedCapture: PartialEq {
    const HISTORY_LIMIT: usize;

    fn capture_identity(&self) -> &CaptureIdentity;
    fn validate_saved(&self) -> Result<()>;
}

/// The host binds the authenticated original and the closed dataset roster.
pub trait OperationalReceipt: PartialEq {
    type NativeDataset;

    fn capture_identity(&self) -> &CaptureIdentity;
    fn is_valid(&self) -> bool;
    fn snapshot(&self) -> Option<&StateSnapshotDescription<DatasetFields<Self::NativeDataset>>>;
}

impl<Read: OperationalReceipt> SavedCapture for Read {
    const HISTORY_LIMIT: usize = MAX_RECORDED_OPERATIONAL_READS;

    fn capture_identity(&self) -> &CaptureIdentity {
        OperationalReceipt::capture_identity(self)
    }

    fn validate_saved(&self) -> Result<()> {
        self.is_valid().then_some(()).ok_or_else(|| culprit_model::locate_error!(crate::invalid_page()))
    }
}

impl<Read> RecordedRead<Read> {
    /// A shared copy holds a read that matches its receipt. The reason of a missing read is written again from its
    /// recipe, and a saved file can hold one that isn't our sentence.
    pub fn keep_valid_for_sharing(
        &mut self,
        valid: impl FnOnce(&Read) -> bool,
        invalid: Message,
        grammar: &GrammarProfile,
    ) {
        match self {
            Self::Captured { read } => {
                if !valid(read) {
                    *self = Self::Unavailable { reason: invalid };
                }
            }
            Self::Unavailable { reason } => *reason = reason.shared(grammar).unwrap_or(invalid),
        }
    }
}

impl<Read: SavedCapture> RecordedRead<Read> {
    /// A withheld entry still occupies its own position. It cannot identify another entry.
    fn capture_identity(&self) -> Option<&CaptureIdentity> {
        match self {
            Self::Captured { read } => Some(read.capture_identity()),
            Self::Unavailable { .. } => None,
        }
    }

    pub fn prepare_for_sharing(&mut self, invalid: Message, grammar: &GrammarProfile) {
        self.keep_valid_for_sharing(|read| read.validate_saved().is_ok(), invalid, grammar);
    }

    pub fn replay<'a>(records: impl IntoIterator<Item = &'a Self>) -> Vec<Result<&'a Self>>
    where
        Read: 'a,
    {
        CaptureHistory::classify(records).entries
    }

    pub fn prepare_append<'a>(records: impl IntoIterator<Item = &'a Self>, read: Box<Read>) -> Result<Option<Self>>
    where
        Read: 'a,
    {
        read.validate_saved()?;
        let candidate = Self::Captured { read };
        let append = CaptureHistory::classify(records).requires_append(&candidate, Read::HISTORY_LIMIT)?;
        Ok(append.then_some(candidate))
    }

    pub fn append(originals: &mut Vec<Self>, read: Box<Read>) -> Result<()> {
        if let Some(record) = Self::prepare_append(originals.iter(), read)? {
            originals.push(record);
        }
        Ok(())
    }
}

struct CaptureHistory<'a, Read> {
    positions: HashMap<&'a CaptureIdentity, usize>,
    entries: Vec<Result<&'a RecordedRead<Read>>>,
    stored: usize,
}

impl<'a, Read: SavedCapture> CaptureHistory<'a, Read> {
    fn classify(records: impl IntoIterator<Item = &'a RecordedRead<Read>>) -> Self {
        let mut history = Self { positions: HashMap::new(), entries: Vec::new(), stored: 0 };
        for record in records {
            history.record(record);
        }
        history
    }

    fn record(&mut self, record: &'a RecordedRead<Read>) {
        self.stored += 1;
        if let Some(identity) = record.capture_identity() {
            match self.positions.entry(identity) {
                Entry::Vacant(slot) => {
                    slot.insert(self.entries.len());
                }
                Entry::Occupied(slot) => {
                    let entry = &mut self.entries[*slot.get()];
                    if entry.as_ref().is_ok_and(|prior| *prior != record) {
                        *entry = Err(DeliveryProblem::Conflict.error());
                    }
                    return;
                }
            }
        }
        self.entries.push(Ok(record));
    }

    /// An exact repeat costs no storage, even at capacity. A conflict takes precedence
    /// over the size limit. Only a new original needs a free position.
    fn requires_append(&self, candidate: &RecordedRead<Read>, capacity: usize) -> Result<bool> {
        let identity = candidate.capture_identity().ok_or_else(crate::invalid_page)?;
        if let Some(&position) = self.positions.get(identity) {
            return match &self.entries[position] {
                Ok(original) if *original == candidate => Ok(false),
                _ => Err(DeliveryProblem::Conflict.error()),
            };
        }
        if self.stored >= capacity {
            return Err(CollectionStop::RowLimit.error());
        }
        Ok(true)
    }
}

/// One bounded interpretation of the shared replay policy; families own admission and every message.
pub fn explain<'a, Read: SavedCapture + 'a, R>(
    originals: impl IntoIterator<Item = &'a RecordedRead<Read>>,
    interpret: impl Fn(&RecordedRead<Read>) -> Result<R>,
    unavailable: fn(&culprit_model::i18n::Message) -> R,
    invalid: culprit_model::i18n::Message,
    overflow: impl FnOnce(usize, usize) -> culprit_model::i18n::Message,
) -> Option<Vec<R>> {
    // Inspect all raw entries before the display cap, so a later conflict cannot leave a measured survivor.
    let entries = RecordedRead::replay(originals);
    explain_entries(entries, interpret, unavailable, invalid, overflow)
}

pub fn explain_entries<Read, R>(
    entries: Vec<Result<&RecordedRead<Read>>>,
    interpret: impl Fn(&RecordedRead<Read>) -> Result<R>,
    unavailable: fn(&culprit_model::i18n::Message) -> R,
    invalid: culprit_model::i18n::Message,
    overflow: impl FnOnce(usize, usize) -> culprit_model::i18n::Message,
) -> Option<Vec<R>> {
    let count = entries.len();
    if count == 0 {
        return None;
    }
    let mut reports = entries
        .into_iter()
        .take(MAX_RECORDED_OPERATIONAL_READS)
        .map(|entry| entry.and_then(&interpret).unwrap_or_else(|_| unavailable(&invalid)))
        .collect::<Vec<_>>();
    if count > MAX_RECORDED_OPERATIONAL_READS {
        reports.push(unavailable(&overflow(MAX_RECORDED_OPERATIONAL_READS, count)));
    }
    Some(reports)
}

#[cfg(test)]
mod tests;
