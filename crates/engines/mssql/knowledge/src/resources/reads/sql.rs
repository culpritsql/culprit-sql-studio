//! Bind the database and pool fields to their respective lower read declarations.
use crate::resources::HistoryTable;

pub const DATABASE: HistoryTable = HistoryTable::database(
    crate::resources::database_history::columns,
    crate::resources::database_history::PROFILE_COLUMNS,
);
pub const POOL: HistoryTable = HistoryTable::pool(crate::resources::pool::history::columns);
