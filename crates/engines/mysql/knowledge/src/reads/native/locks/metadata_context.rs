//! Execute one bounded metadata ticket endpoint.
use super::*;
use crate::reads::session::Value;
use crate::{reads::native::invalid, reads::session::QueryRead};
use crate::metadata_locks::{decode_tickets, ticket_query};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;

pub async fn read<R: QueryRead>(
    reader: &mut R,
    database: &str,
    thread: u64,
    limit: u32,
) -> Result<crate::metadata_locks::TicketSnapshot> {
    if limit == 0 || limit >= MAX_BLOCKING_PARTICIPANTS {
        return Err(invalid());
    }
    let rows =
        reader.read(&ticket_query(limit), vec![Value::UInt(thread), Value::from(database)], limit as usize + 2).await?;
    decode_tickets(&rows, limit)
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
