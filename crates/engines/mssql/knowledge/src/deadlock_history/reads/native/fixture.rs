use crate::deadlock_history::reads::native::{Event, Origin, decode_with_parser, read_with_parser};
use crate::row::NativeRow;
use culprit_model::Result;

pub async fn read<R: crate::session::SqlServerSession>(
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

pub fn decode(row: &NativeRow) -> Result<Event> {
    decode_with_parser(row).map_err(|failure| failure.error)
}
