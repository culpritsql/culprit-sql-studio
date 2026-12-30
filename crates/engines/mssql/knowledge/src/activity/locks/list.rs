//! The list of all locks of a server.
//!
//! SQL Server builds all rows of sys.dm_tran_locks before a filter applies, and it does that once more for each join with the
//! same view. So a statement reads the view once, and its time limit protects the server.
//!
//! No statement asks beforehand how many locks there are, because no counter says it. "Lock Blocks" counts what is locked: it
//! showed 2,003 while 100,104 locks were held. "Lock Owner Blocks" counts the locks, but it stayed at 240,125 for a minute after
//! all but 4 were gone. That would leave out a short list right after a large transaction, just when somebody asks who blocked.
//!
//! An incident lists the locks at most three times, with a time limit of one second each: once for the statement that took the
//! lock, and twice for the queue behind a schema lock. The second of these two is left out if the first one ran out of time. An
//! answer without the list is an answer too, so the incident doesn't ask again. If the whole read fails, it asks again after a
//! minute at the earliest. Live has a limit of two seconds for its list. Then it rests for fifty times as long as the list
//! took, but at most for a minute. When a limit is over, Culprit waits a quarter of a second for the answer before it tells
//! SQL Server to stop.
use crate::activity::reads::visibility::{MISSING_RIGHT_ERRORS, refused};
use crate::row::{NativeRow, invalid_data, text};
use culprit_model::{
    Error, ErrorCode, Result,
    error::{DatabaseFailure, SourceRefusal},
};

/// Whether SQL Server gave the list of its locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockList {
    Read,
    /// The login lacks the right that [`missing_right`](crate::activity::reads::visibility::missing_right) names.
    Refused,
}

impl LockList {
    /// What the column `list` says.
    pub fn read(row: &NativeRow) -> Result<Self> {
        match text(row, "list")?.as_str() {
            "read" => Ok(Self::Read),
            "refused" => Ok(Self::Refused),
            _ => Err(invalid_data()),
        }
    }

    /// For an answer that is nothing without the list.
    pub fn require(self) -> Result<()> {
        match self {
            Self::Read => Ok(()),
            Self::Refused => {
                let error = Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None);
                Err(refused(error).with_refusal(SourceRefusal::missing_right(crate::rights::SERVER_STATE.named)))
            }
        }
    }
}

/// Runs `read`, which lists the locks. `@list` then says whether SQL Server let the login do that.
pub fn unless_refused(read: &str) -> String {
    format!(
        "BEGIN TRY
{read}
 SET @list='read';
END TRY
BEGIN CATCH
 IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS}) THROW;
 SET @list='refused';
END CATCH;"
    )
}

#[cfg(test)]
mod tests;
