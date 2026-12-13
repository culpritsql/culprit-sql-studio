pub(crate) use culprit_mssql_knowledge::deadlock_history::reads::database::*;

use super::native::Event;
use crate::read::{Parameter, ReadError};
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::CollectionStop;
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
