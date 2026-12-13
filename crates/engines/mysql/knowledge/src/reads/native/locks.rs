//! Native lock-view layouts shared by interactive activity and persistent collection.
pub use crate::lock_capture::LiveLockWait;
pub use crate::lock_capture::{LockPair, METADATA_LOCK_WAITS_SQL, decode_lock_rows, row_waits};
use crate::reads::session::Rec;
use culprit_model::Result;

pub mod metadata_context;
pub mod selected;

pub fn decode(rows: Vec<Rec>) -> Result<Vec<LockPair>> {
    decode_lock_rows(&rows)
}
