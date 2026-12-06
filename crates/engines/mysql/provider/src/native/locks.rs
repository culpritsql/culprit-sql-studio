//! Native lock-view layouts shared by interactive activity and persistent collection.
use crate::rows::Rec;
use culprit_model::Result;
pub use culprit_mysql_knowledge::lock_capture::LiveLockWait;
pub(crate) use culprit_mysql_knowledge::lock_capture::{
    LockPair, METADATA_LOCK_WAITS_SQL, decode_lock_rows, row_waits,
};

pub(crate) mod metadata_context;
pub(crate) mod selected;

pub(crate) fn decode(rows: Vec<Rec>) -> Result<Vec<LockPair>> {
    decode_lock_rows(&rows)
}
