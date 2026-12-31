//! A node says from its own samples who worked there.
use super::metadata;
use crate::{
    node_work::{MAX_NODE_WORK, NODE_WORK_SOURCE, NodeTrouble, NodeWork, NodeWorkRequest, query},
    probe::{AshRequests, Probe},
    reads::{
        approval::Approval,
        recipes::{Registration, TELEMETRY},
    },
};
use culprit_model::{Error, ErrorCode, GrammarProfile, Result, StateSourceCoverage, coverage::SourcePart, t};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext,
    text_query::{ArrayParameter, NoticeRead},
};

/// The session's own setup, three questions about the node before the answer and three after it. An incident waits for the
/// answer, so there is more time than in a poll.
pub(crate) const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: 1,
    page_rows: 1,
    max_queries: 8,
    statement_timeout_ms: 1_500,
    total_timeout_ms: 10_000,
    ..TELEMETRY
};

pub(crate) fn statements(_: &Registration, _: &Probe) -> Result<Vec<String>> {
    let slow = NodeTrouble::SlowStorage { request_id: String::new() };
    let killed = NodeTrouble::KilledProcess { query_id: None };
    Ok(vec![query(&slow), query(&killed)])
}

pub struct NodeWorkRead {
    pub context: NativeReadContext,
    pub work: NodeWork,
    pub coverage: StateSourceCoverage,
}

/// Which server is asked, and how it writes a statement.
pub struct Endpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    pub grammar: &'static GrammarProfile,
}

pub async fn capture(
    io: &mut impl NoticeRead,
    endpoint: &Endpoint<'_>,
    request: &NodeWorkRequest,
    approval: Approval<'_>,
) -> Result<NodeWorkRead> {
    approval.ensure_active()?;
    let before = metadata::read(io, endpoint.host, endpoint.port).await?;
    approval.admit(io, &before)?;
    if before.named()?.node != request.node {
        // The address leads to another node by now, and that one has other samples.
        return Err(CollectionStop::SourceChanged.error());
    }
    if before.probe.statement_role.is_some() {
        return Err(not_allowed());
    }
    if before.probe.ash_requests != AshRequests::WithSession {
        return Err(unsupported());
    }
    let notices = io.notices();
    let (sql, parameters) = (query(&request.trouble), ArrayParameter::Text(request.parameters()?));
    let rows = io.query_array_rows(&sql, parameters, MAX_NODE_WORK + 1).await?;
    if io.notices() != notices {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let after = metadata::read(io, endpoint.host, endpoint.port).await?;
    let context = before.completed_action_context(&after).ok_or_else(|| CollectionStop::SourceChanged.error())?;
    approval.complete(io, &context)?;
    let (work, is_whole) = request.clone().answer(context.observed_from.clone(), &rows, endpoint.grammar)?;
    let part = (!is_whole).then_some(SourcePart::FirstRows { of: None });
    let coverage = StateSourceCoverage::collected(NODE_WORK_SOURCE.into(), 1).with_part(part);
    Ok(NodeWorkRead { context, work, coverage })
}

fn not_allowed() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("incident.ysql.node_work.missing_right"))
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, t!("collection.unsupported"))
}

#[cfg(test)]
mod tests;
