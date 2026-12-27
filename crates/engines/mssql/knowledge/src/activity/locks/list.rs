//! The list of all locks of a server.
//!
//! SQL Server builds all rows of sys.dm_tran_locks before a filter applies, and it also does that once more for each join
//! with the same view. So a statement reads the view once, and only after a counter has said how many locks the server
//! holds.
//!
//! SQL Server 2025 brings that counter up to date only while somebody takes many locks. It can stay high for a while after
//! they are gone, and then the list isn't read although it could be.
use crate::activity::reads::visibility::refused;
use crate::row::{NativeRow, invalid_data, optional_integer, text};
use culprit_model::{Error, ErrorCode, Result, error::DatabaseFailure, message};

/// SQL Server lists all locks of the server for each read of them. On a busy test server 100,000 cost it 0.2 to 0.4 seconds of
/// processor time, and 240,000 cost 0.6 to 1.1 seconds. So whoever reads the list often has to rest after it.
pub const MAX_LISTED_LOCKS: u64 = 250_000;

/// Whether SQL Server gave the list of its locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockList {
    Read,
    /// The login lacks the right that [`missing_right`](crate::activity::reads::visibility::missing_right) names.
    Refused,
    /// The server holds more locks than Culprit lists.
    TooLong {
        held: u64,
    },
    Unknown,
}

impl LockList {
    /// What the columns `list` and `locks_held` say.
    pub fn read(row: &NativeRow) -> Result<Self> {
        let held = optional_integer(row, "locks_held")?.and_then(|held| u64::try_from(held).ok());
        match (text(row, "list")?.as_str(), held) {
            ("read", _) => Ok(Self::Read),
            ("refused", _) => Ok(Self::Refused),
            ("too-long", Some(held)) => Ok(Self::TooLong { held }),
            ("unknown", _) => Ok(Self::Unknown),
            _ => Err(invalid_data()),
        }
    }

    /// For an answer that is nothing without the list.
    pub fn require(self) -> Result<()> {
        match self {
            Self::Read => Ok(()),
            Self::Refused => {
                Err(refused(Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None)))
            }
            Self::TooLong { .. } => Err(Error::new(ErrorCode::Unsupported, message!("provider.mssql.locks.too_many"))),
            Self::Unknown => Err(Error::new(ErrorCode::QueryFailed, message!("provider.mssql.locks.not_counted"))),
        }
    }
}

/// Runs `read` only if the server holds at most `@most` locks. `@held` and `@list` then say what became of it.
pub fn if_short_enough(read: &str) -> String {
    format!(
        " SELECT @held=MAX(cntr_value) FROM sys.dm_os_performance_counters
  WHERE counter_name=N'Lock Blocks' AND object_name LIKE N'%:Memory Manager%';
 IF @held>@most SET @list='too-long';
 IF @held<=@most
 BEGIN
{read}
  SET @list='read';
 END;"
    )
}

#[cfg(test)]
mod tests;
