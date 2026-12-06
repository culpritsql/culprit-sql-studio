//! Bind the database and pool fields to their respective lower read declarations.
use culprit_mssql_knowledge::resources::HistoryTable;

pub(super) const DATABASE: HistoryTable =
    HistoryTable::database(super::sample::columns, super::sample::PROFILE_COLUMNS);
pub(super) const POOL: HistoryTable = HistoryTable::pool(culprit_mssql_knowledge::resources::pool::history::columns);
