//! Whether this server has a column of one of its own views.
//!
//! `sys.all_columns` says it too, but a statement that reads it needs statistics of a table that belongs to the database.
//! When they are due, SQL Server renews them before it makes a plan and writes them to the log. While that log is full,
//! it waits for more than a second before it goes on without them. A poll has only a second, so it had no answer then.

/// SQL for how many bytes the column takes. It's NULL for a column that the server lacks or doesn't show.
macro_rules! column_bytes {
    ($view:literal, $column:literal) => {
        concat!("COL_LENGTH(N'", $view, "',N'", $column, "')")
    };
}
pub(crate) use column_bytes;
