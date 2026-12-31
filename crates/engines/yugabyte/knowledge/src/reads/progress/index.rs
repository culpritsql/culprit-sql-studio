//! YSQL index progress is local to the issuing backend. Heap blocks and PostgreSQL lockers are not YSQL work.
use super::optional_row;
pub(super) use crate::maintenance_progress::{
    INDEX_PROGRESS_SOURCE as SOURCE, YsqlMaintenanceProgressObservation, decode_index_progress,
    index_progress_sql as sql,
};
use crate::own_node::OwnNode;
use culprit_model::{ActivityKey, Result};
use culprit_protocol::text_query::{ArrayParameter, QueryRead};

pub(super) async fn read(
    reader: &mut impl QueryRead,
    own: OwnNode,
    database: u32,
    node: &str,
    actor: &ActivityKey,
) -> Result<Option<YsqlMaintenanceProgressObservation>> {
    let (query, params) = sql(own, database, node, actor)?;
    let rows = reader.query_array_rows(&query, ArrayParameter::Text(params), 2).await?;
    optional_row(rows)?.map(|row| decode_index_progress(&row, database, node, actor)).transpose()
}
