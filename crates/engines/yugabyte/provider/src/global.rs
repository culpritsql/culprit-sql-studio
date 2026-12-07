//! Optional native global views are read only when already configured. Culprit never enables the preview or creates
//! foreign views while collecting a production database.
use crate::read::QueryRead;
use culprit_model::Result;
#[cfg(any(test, feature = "native-test-support"))]
use culprit_pgwire::ObservedSession;
use culprit_pgwire_host::ArrayParameter;
pub(crate) use culprit_yugabyte_knowledge::probe::MAX_FANOUT_NODES;
use culprit_yugabyte_knowledge::probe::{
    CONFIGURED_GLOBAL_VIEW_SQL, decode_configured_global_view, decode_nodes, nodes_sql,
};
use std::collections::BTreeSet;

pub(crate) async fn configured(
    client: &mut impl QueryRead,
    base: &str,
    profile: &culprit_model::Profile,
) -> Result<Option<culprit_yugabyte_knowledge::family::QuotedRelation>> {
    configured_name(client, base)
        .await?
        .map(|(schema, name)| culprit_yugabyte_knowledge::family::QuotedRelation::qualified(profile, &schema, &name))
        .transpose()
}

pub(crate) async fn configured_name(client: &mut impl QueryRead, base: &str) -> Result<Option<(String, String)>> {
    let rows =
        client.query_array_rows(CONFIGURED_GLOBAL_VIEW_SQL, ArrayParameter::Text(vec![base.to_owned()]), 2).await?;
    Ok(rows.first().map(decode_configured_global_view))
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn nodes(session: &ObservedSession) -> Result<BTreeSet<String>> {
    nodes_from(&mut culprit_pgwire_host::BorrowedRead::new(session)).await
}

pub(crate) async fn nodes_from(reader: &mut impl culprit_pgwire_host::NoticeRead) -> Result<BTreeSet<String>> {
    let before = reader.notices();
    let rows = reader.query(&nodes_sql(), MAX_FANOUT_NODES + 1).await?;
    if rows.len() > MAX_FANOUT_NODES {
        return Err(culprit_protocol::CollectionStop::RowLimit.error());
    }
    decode_nodes(&rows)
        .filter(|_| reader.notices() == before)
        .ok_or_else(|| culprit_model::Error::invalid(culprit_model::t!("provider.yugabyte.error.node_inventory")))
}
