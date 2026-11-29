//! Decode only the native binlog sender verdict inside the receiver's fatal-packet diagnostic.
//! The wrapper belongs to the replica version, the inner error to the source version.
//! See mysql-server sql/rpl_replica.cc, sql/binlog.cc and ER_SOURCE_HAS_PURGED_REQUIRED_GTIDS.
use crate::rows::Rec;

pub(super) fn reports_purged_gtids(row: &Rec) -> bool {
    if !matches!(row.unsigned("last_io_errno"), Ok(Some(1236 | 13114))) {
        return false;
    }
    let Some(message) = row.text_bytes("last_io_error") else { return false };
    let Some(reason) = message
        .strip_prefix(b"Got fatal error 1236 from source when reading data from binary log: '")
        .or_else(|| message.strip_prefix(b"Got fatal error 1236 from master when reading data from binary log: '"))
    else {
        return false;
    };
    // The trailing server-supplied GTID list can be truncated. Neither that list nor the raw
    // diagnostic crosses the adapter boundary. An unfamiliar translation keeps the numeric failure.
    reason.starts_with(b"Cannot replicate because the source purged required binary logs. Replicate the missing transactions from elsewhere,")
        || reason.starts_with(b"The slave is connecting using CHANGE MASTER TO MASTER_AUTO_POSITION = 1, but the master has purged binary logs containing GTIDs that the slave requires. Replicate the missing transactions from elsewhere,")
}
