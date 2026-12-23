pub(crate) use culprit_mssql_knowledge::deadlock_history::reads::native::*;

use crate::{read::Parameter, value::Rec};
use culprit_model::Result;

pub(crate) async fn read<R: crate::read::NativeRead>(
    io: &mut R,
    origin: Origin,
    database: &str,
    from: &str,
    until: &str,
    limit: usize,
    newest_first: bool,
) -> Result<Vec<Event>> {
    read_with_parser(io, origin, database, from, until, limit, newest_first).await.map_err(|failure| failure.error)
}

fn decode(row: &Rec) -> Result<Event> {
    decode_with_parser(row).map_err(|failure| failure.error)
}

mod tests;
