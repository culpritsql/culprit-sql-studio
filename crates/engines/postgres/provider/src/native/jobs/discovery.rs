//! Driver execution for TimescaleDB view discovery; SQL and schema checks live in Knowledge.
use super::*;
use culprit_postgres_knowledge::timescale::jobs::discovery as knowledge;
pub(super) use knowledge::{Discovery, View};

pub(super) async fn read<R: QueryRead>(
    reader: &mut R,
    database_oid: &str,
    anchor: &str,
) -> Result<(Discovery, Option<String>)> {
    let (anchor, sql, params) = knowledge::discovery_sql(database_oid, anchor)?;
    let rows = reader.query_array_rows(&sql, culprit_pgwire_host::ArrayParameter::Text(params), 6).await?;
    knowledge::decode_discovery(&rows, database_oid, &anchor)
}
