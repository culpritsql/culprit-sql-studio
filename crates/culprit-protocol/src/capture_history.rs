//! Classify a saved history before applying presentation limits. Repeating an original
//! keeps its first position. A contradiction withdraws it even beyond the display limit.
use std::collections::{HashMap, hash_map::Entry};

use culprit_model::{
    CaptureIdentity, Result,
    error_detail::{CollectionStop, DeliveryProblem},
};

/// A withheld entry still occupies its own position. It cannot identify another entry.
pub trait RecordedCapture: PartialEq {
    fn capture_identity(&self) -> Option<&CaptureIdentity>;
}

pub struct CaptureHistory<'a, T> {
    positions: HashMap<&'a CaptureIdentity, usize>,
    entries: Vec<Result<&'a T>>,
    stored: usize,
}

impl<'a, T: RecordedCapture> CaptureHistory<'a, T> {
    pub fn classify(records: impl IntoIterator<Item = &'a T>) -> Self {
        let mut history = Self { positions: HashMap::new(), entries: Vec::new(), stored: 0 };
        for record in records {
            history.record(record);
        }
        history
    }

    fn record(&mut self, record: &'a T) {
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
    pub fn requires_append(&self, candidate: &T, capacity: usize) -> Result<bool> {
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

    pub fn into_entries(self) -> Vec<Result<&'a T>> {
        self.entries
    }
}

#[cfg(test)]
mod tests;
