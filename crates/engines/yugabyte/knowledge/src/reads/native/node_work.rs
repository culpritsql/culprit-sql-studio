//! A node says from its own samples who worked there, or the node that Culprit reads gets them from it.
use super::{
    long_waits::shows_all_nodes,
    metadata::{self, Metadata},
};
use crate::{
    docdb::NodeId,
    family::{declared::Recipe, rights::ALL_STATS},
    long_waits::NotAsked,
    node_work::{
        AskedAt, MAX_NODE_WORK, NODE_WORK_SOURCE, NodeTrouble, NodeWork, NodeWorkRequest, OTHERS_WITH_NAMES,
        busiest_others, query,
    },
    own_scans::NodeAnalysis,
    probe::{AshRequests, Probe, may_ask_all_nodes_sql, show_all_nodes_sql},
    reads::{
        approval::Approval,
        declaration::{DeclaredRecipe, Form, FormedRead, TELEMETRY},
        global,
    },
    row::Columns,
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::{Answers, row},
    reads::recorded,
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
    text_query::{ArrayParameter, NoticeRead, Row},
};

/// The session's own setup, two questions about the node before the answer and two after it. The samples of another node
/// need four more. An incident waits for the answer, so there is more time than in a poll.
const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: 1,
    page_rows: 1,
    max_queries: 10,
    statement_timeout_ms: 1_500,
    total_timeout_ms: 10_000,
    ..TELEMETRY
};

pub struct WhoWorked;

impl DeclaredRecipe for WhoWorked {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.node-work"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approved::WithoutNumbers(
            Releases::Every,
            "The samples of a slow node that another one has to ask for took up to 804 ms on 2026.1, with 18 nodes \
             on the same four processors, and the samples of the asked node never more than 184. A node that hangs \
             can keep the question waiting for five seconds. It waits then and uses no processor. An incident needs \
             the answer, and it asks once.",
        ),
        on_standby: OnStandby::Answers,
        sources: &[NODE_WORK_SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);

    /// One for each trouble, because each has a statement of its own. The last one is about another node.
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
            Answers::default()
                .to(["AS may_set"], [row(&[("has_view", Some("t")), ("is_on", Some("f")), ("may_set", Some("t"))])])
                .to(["AS all_nodes"], [])
                .to(["AS node", "sum(sample_weight)"], [row(&[("node", Some(recorded::NODE))])])
                .to(["AS works FROM", "gv$pg_stat_activity"], workers(Some("true"))),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"total": "100", "workers": [{"amount": "71"}, {"amount": "20"}]})
    }
}

impl FormedRead for WhoWorked {
    const FORM: Form = Form::NodeWork;

    fn statements(_: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
        let slow = NodeTrouble::SlowStorage { request_id: String::new() };
        let killed = NodeTrouble::KilledProcess { query_id: None };
        let mut statements = vec![query(&slow, AskedAt::TheNode), query(&killed, AskedAt::TheNode)];
        if let Some(may_ask) = may_ask_all_nodes_sql(server.compatibility) {
            let through_another = query(&slow, AskedAt::AnotherNode);
            let [on, off] = [true, false].map(show_all_nodes_sql);
            statements.extend([may_ask.to_owned(), on, busiest_others(), through_another, off]);
        }
        Ok(statements)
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
    let is_itself = before.named()?.node == request.node;
    if !is_itself && !request.trouble.is_seen_by_all_nodes() {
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
    let rows = if is_itself {
        let sql = query(&request.trouble, AskedAt::TheNode);
        io.query_array_rows(&sql, ArrayParameter::Text(request.parameters()?), MAX_NODE_WORK + 1).await?
    } else {
        through_another(io, &before, request).await?
    };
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

/// Nobody asks more nodes than necessary: the one in trouble, and a few that can name the sessions.
async fn through_another(io: &mut impl NoticeRead, asked: &Metadata, request: &NodeWorkRequest) -> Result<Vec<Row>> {
    let is_on = shows_all_nodes(io, asked.probe.compatibility).await?.map_err(|why| match why {
        NotAsked::NotAllowed => Error::new(ErrorCode::PermissionDenied, t!("incident.ysql.wait.not_allowed")),
        _ => unsupported(),
    })?;
    if !is_on {
        io.query(&show_all_nodes_sql(true), 1).await?;
    }
    let mut parameters = request.parameters()?;
    let values = ArrayParameter::Text(parameters.clone());
    let busiest = global::ask(io, &busiest_others(), Some(values), OTHERS_WITH_NAMES).await?;
    // The one in trouble always says whether its own sessions have ended.
    let mut named = request.node.clone();
    for row in &busiest {
        named += ",";
        named += NodeId::parse(Columns(row).text("node")?)?.as_str();
    }
    parameters.push(named);
    let sql = query(&request.trouble, AskedAt::AnotherNode);
    let rows = global::ask(io, &sql, Some(ArrayParameter::Text(parameters)), MAX_NODE_WORK + 1).await?;
    if !is_on {
        io.query(&show_all_nodes_sql(false), 1).await?;
    }
    Ok(rows)
}

fn not_allowed() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("incident.ysql.node_work.missing_right"))
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, t!("collection.unsupported"))
}

#[cfg(test)]
mod tests;
