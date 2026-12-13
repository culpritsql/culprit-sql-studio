pub(crate) use culprit_mssql_knowledge::deadlock_history::reads::database::*;

use super::native::Event;
use crate::read::{Parameter, ReadError};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::CollectionStop;
pub(crate) async fn read<R: crate::read::NativeRead>(
    io: &mut R,
    database: &str,
    from: &str,
    until: &str,
    limit: usize,
    newest_first: bool,
) -> Result<Vec<Event>> {
    read_with_parser(io, database, from, until, limit, newest_first).await.map_err(|failure| failure.error)
}

fn decode(
    xml: &str,
    database: &str,
    generation: &str,
    from: &str,
    until: &str,
    maximum_events: usize,
) -> Result<Vec<Event>> {
    decode_with_parser(xml, database, generation, from, until, maximum_events).map_err(|failure| failure.error)
}

pub(crate) mod tests;
