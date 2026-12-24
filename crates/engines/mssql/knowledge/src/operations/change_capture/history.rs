//! Keep local CDC and change-feed evidence independent through replay.
use super::{ChangeCaptureSource, MssqlChangeCaptureFamily, MssqlDataset};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::capture_history::{OperationalReceipt, RecordedRead, SavedCapture};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct RecordedChangeCaptureHistories<Read> {
    cdc: Vec<RecordedRead<Read>>,
    change_feed: Vec<RecordedRead<Read>>,
}

impl<Read> Default for RecordedChangeCaptureHistories<Read> {
    fn default() -> Self {
        Self { cdc: Vec::new(), change_feed: Vec::new() }
    }
}

impl<Read> RecordedChangeCaptureHistories<Read> {
    pub fn originals(&self, family: MssqlChangeCaptureFamily) -> &[RecordedRead<Read>] {
        match family {
            MssqlChangeCaptureFamily::Cdc => &self.cdc,
            MssqlChangeCaptureFamily::ChangeFeed => &self.change_feed,
        }
    }
}

impl<Read: SavedCapture> RecordedChangeCaptureHistories<Read> {
    pub fn prepare_for_sharing(&mut self, grammar: &culprit_model::GrammarProfile) {
        for read in self.cdc.iter_mut().chain(&mut self.change_feed) {
            read.prepare_for_sharing(culprit_model::message!("view.change_capture.history.invalid"), grammar);
        }
    }
}

impl<Read: OperationalReceipt> RecordedChangeCaptureHistories<Read>
where
    Read::NativeDataset: From<MssqlDataset> + PartialEq,
{
    /// Check the native family before the shared receipt, idempotence and capacity checks.
    pub fn append(&mut self, family: MssqlChangeCaptureFamily, read: Box<Read>) -> Result<()> {
        if !read.snapshot().is_some_and(|header| family.accepts_header(header)) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let originals = match family {
            MssqlChangeCaptureFamily::Cdc => &mut self.cdc,
            MssqlChangeCaptureFamily::ChangeFeed => &mut self.change_feed,
        };
        RecordedRead::append(originals, read)
    }
}

#[cfg(test)]
mod tests;
