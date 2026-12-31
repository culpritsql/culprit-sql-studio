//! Execute one bounded metadata ticket endpoint.
use super::*;
use crate::metadata_locks::{decode_tickets, ticket_query};
use crate::names::Names;
use crate::reads::session::Value;
use crate::{reads::native::invalid, reads::session::QueryRead};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;

pub async fn read<R: QueryRead>(
    reader: &mut R,
    names: Names<'_>,
    thread: u64,
    limit: u32,
) -> Result<crate::metadata_locks::TicketSnapshot> {
    if limit == 0 || limit >= MAX_BLOCKING_PARTICIPANTS {
        return Err(invalid());
    }
    let parameters = vec![Value::UInt(thread), Value::from(names.listed()?)];
    let mut rows = reader.read(&ticket_query(limit), parameters, limit as usize + 2).await?;
    names.as_in_the_catalog(&mut rows, &["object_schema"])?;
    decode_tickets(&rows, limit)
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
