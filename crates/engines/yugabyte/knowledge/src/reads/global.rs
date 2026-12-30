//! Optional native global views are read only when already configured. Culprit never enables the preview or creates
//! foreign views while collecting a production database.
pub(crate) use crate::probe::MAX_FANOUT_NODES;
use crate::probe::{CONFIGURED_GLOBAL_VIEW_SQL, decode_configured_global_view, decode_nodes, nodes_sql};
use culprit_model::Result;
use culprit_protocol::text_query::ArrayParameter;
use culprit_protocol::text_query::QueryRead;
use std::collections::BTreeSet;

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
