//! A node says from its own samples who worked there.
use super::metadata;
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::{Answers, row},
    reads::recorded,
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    node_work::{MAX_NODE_WORK, NODE_WORK_SOURCE, NodeTrouble, NodeWork, NodeWorkRequest, query},
    own_scans::NodeAnalysis,
    probe::{AshRequests, Probe},
    reads::{
        approval::Approval,
        declaration::{DeclaredRecipe, Form, FormedRead, TELEMETRY},
    },
};
use culprit_model::{
    Error, ErrorCode, GrammarProfile, Result, StateSourceCoverage, coverage::SourcePart,
    derived_diagnosis::EvidenceUse, releases::Releases, t,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, RecipePurpose,
    declared_reads::{Approval as Approved, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, NoticeRead},
};

/// The session's own setup, three questions about the node before the answer and three after it. An incident waits for the
/// answer, so there is more time than in a poll.
const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: 1,
    page_rows: 1,
    max_queries: 8,
    statement_timeout_ms: 1_500,
    total_timeout_ms: 10_000,
    ..TELEMETRY
};

pub struct WhoWorked;

impl DeclaredRecipe for WhoWorked {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.node-work"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approved::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[NODE_WORK_SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);

    /// One for each trouble, because each has a statement of its own.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let text = recorded::statement();
        let bytes = text.len().to_string();
        let worker = |application, amount, same_tablets| {
            row(&[
                ("login", Some("batch")),
                ("database", Some("shop")),
                ("application", Some(application)),
                ("host", Some("10.2.3.4")),
                ("session_on", Some(recorded::NODE)),
                ("process", Some("42")),
                ("started", Some(recorded::BACKEND)),
                ("query", Some("5")),
                ("database_oid", Some(recorded::DATABASE)),
                ("userid", Some("16391")),
                ("amount", Some(amount)),
                ("sessions", Some("2")),
                ("same_tablets", same_tablets),
                ("ended", Some("false")),
                ("total", Some("100")),
                ("statement", Some(&text)),
                ("statement_bytes", Some(&bytes)),
                ("statement_cut", Some("false")),
            ])
        };
        let workers = |same| [worker("nightly-import", "71", same), worker("nightly-report", "20", same)];
        vec![
            Answers::default().to(["AS works FROM"], workers(Some("true"))),
            Answers::default().to(["pss_mem_bytes"], workers(None)),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"total": "100", "workers": [{"amount": "71"}, {"amount": "20"}]})
    }
}

impl FormedRead for WhoWorked {
    const FORM: Form = Form::NodeWork;

    fn statements(_: &CollectionBudget, _: &Probe) -> Result<Vec<String>> {
        let slow = NodeTrouble::SlowStorage { request_id: String::new() };
        let killed = NodeTrouble::KilledProcess { query_id: None };
        Ok(vec![query(&slow), query(&killed)])
    }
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
