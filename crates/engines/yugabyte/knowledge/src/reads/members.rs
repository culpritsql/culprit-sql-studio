//! Who else counts for itself in this cluster. A capture has only the counts of the node that answered.
use crate::{activity::node_id, probe::MAX_FANOUT_NODES};
use culprit_model::{
    ErrorCode, Result,
    coverage::{OtherMember, OtherMembers},
};
use culprit_protocol::text_query::{NoticeRead, Row};

pub(super) fn sql() -> String {
    format!(
        "SELECT uuid::text AS node,host::text AS host FROM pg_catalog.yb_servers() ORDER BY uuid LIMIT {}",
        MAX_FANOUT_NODES + 1
    )
}

/// The nodes beside the one that answers. `source` is the name of the same read on one of them. If a node can't say all of
/// them, the list says so, and nobody takes the counts of some nodes for those of the cluster.
pub(super) async fn read(
    reader: &mut impl NoticeRead,
    own: &str,
    source: impl Fn(&str) -> String,
) -> Result<OtherMembers> {
    let notices = reader.notices();
    let rows = match reader.query(&sql(), MAX_FANOUT_NODES + 1).await {
        Ok(rows) => rows,
        Err(error)
            if matches!(error.code, ErrorCode::PermissionDenied | ErrorCode::Unsupported | ErrorCode::QueryFailed)
                && error.detail.is_none() =>
        {
            Vec::new()
        }
        Err(error) => return Err(error),
    };
    let text = |row: &Row, name| row.value(name).flatten().filter(|value| !value.is_empty()).map(str::to_owned);
    let nodes: Vec<_> =
        rows.iter().filter_map(|row| Some((node_id(&text(row, "node")?)?, text(row, "host")))).collect();
    let all_listed = rows.len() <= MAX_FANOUT_NODES
        && nodes.len() == rows.len()
        && nodes.iter().any(|(node, _)| node == own)
        && reader.notices() == notices;
    let others = nodes.into_iter().filter(|(node, _)| node != own).take(MAX_FANOUT_NODES);
    let listed = others.map(|(node, host)| OtherMember { source: source(&node), name: host.unwrap_or(node) });
    Ok(OtherMembers { listed: listed.collect(), all_listed })
}
