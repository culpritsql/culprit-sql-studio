//! Optional native global views are read only when already configured. Culprit never enables the preview or creates
//! foreign views while collecting a production database.
pub(crate) use crate::probe::MAX_FANOUT_NODES;
use crate::probe::{CONFIGURED_GLOBAL_VIEW_SQL, decode_configured_global_view, decode_nodes, nodes_sql};
use culprit_model::Result;
use culprit_protocol::text_query::{ArrayParameter, QueryRead, Row};
use std::{collections::BTreeSet, time::Duration};

/// So long a node waits for one that hangs, for all of them at once. No setting of a session makes this shorter.
/// <https://github.com/yugabyte/yugabyte-db/blob/2026.1/src/yb/tserver/pg_client_service.cc>
pub(crate) const WAIT_FOR_A_NODE: Duration = Duration::from_secs(5);

/// While a node hangs, a question to it ends so much later than its limit, which is `pg_client_extra_timeout_ms`. A limit of
/// one second took 2.1 to 3.1 on 2026.1, and one of two seconds 3.2 to 4.1.
pub(crate) const MORE_THAN_ITS_LIMIT: Duration = Duration::from_secs(2);

/// A question that the node passes on to all others. While it waits for them, it doesn't look at the limit of its statement,
/// so the end of this one can come late, and of no other.
pub(crate) async fn ask(
    reader: &mut impl QueryRead,
    sql: &str,
    values: Option<ArrayParameter>,
    row_limit: usize,
) -> Result<Vec<Row>> {
    reader.server_may_answer_after(WAIT_FOR_A_NODE);
    let answer = match values {
        Some(values) => reader.query_array_rows(sql, values, row_limit).await,
        None => reader.query(sql, row_limit).await,
    };
    reader.server_may_answer_after(Duration::ZERO);
    answer
}

pub(crate) async fn configured(
    client: &mut impl QueryRead,
    base: &str,
    profile: &culprit_model::Profile,
) -> Result<Option<crate::family::QuotedRelation>> {
    configured_name(client, base)
        .await?
        .map(|(schema, name)| crate::family::QuotedRelation::qualified(profile, &schema, &name))
        .transpose()
}

pub(crate) async fn configured_name(client: &mut impl QueryRead, base: &str) -> Result<Option<(String, String)>> {
    let rows =
        client.query_array_rows(CONFIGURED_GLOBAL_VIEW_SQL, ArrayParameter::Text(vec![base.to_owned()]), 2).await?;
    Ok(rows.first().map(decode_configured_global_view))
}

/// For a read that asks each of them. It stops if they are too many for that.
pub async fn nodes_from(reader: &mut impl culprit_protocol::text_query::NoticeRead) -> Result<BTreeSet<String>> {
    at_most(reader, MAX_FANOUT_NODES).await
}

/// All nodes of the cluster, or an error if there are more.
pub(crate) async fn at_most(
    reader: &mut impl culprit_protocol::text_query::NoticeRead,
    most: usize,
) -> Result<BTreeSet<String>> {
    let before = reader.notices();
    let rows = reader.query(&nodes_sql(most), most + 1).await?;
    if rows.len() > most {
        return Err(culprit_protocol::CollectionStop::RowLimit.error());
    }
    decode_nodes(&rows)
        .filter(|_| reader.notices() == before)
        .ok_or_else(|| culprit_model::Error::invalid(culprit_model::t!("provider.yugabyte.error.node_inventory")))
}
