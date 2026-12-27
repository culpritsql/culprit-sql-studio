//! Native lock-view layouts shared by interactive activity and persistent collection.
pub use crate::lock_capture::LiveLockWait;
pub use crate::lock_capture::{
    Blocker, LockPair, MetadataWaits, RowLockList, contested_locks_sql, decode_lock_rows, decode_metadata_waits,
};
use crate::reads::session::Rec;
use culprit_model::Result;

pub mod metadata_context;
pub mod prepared;
pub(crate) mod queues;
pub mod selected;

pub fn decode(rows: Vec<Rec>) -> Result<Vec<LockPair>> {
    decode_lock_rows(&rows)
}
