//! One script for each streamed read, on the servers that its row admits.
use super::*;
use crate::telemetry::held::tests::server::{Answer, HOST, PORT, ScriptedSession, Server};
use crate::telemetry::held::tests::{Captured, owner};
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability,
    catalog::{capture::CatalogRead, reads::capture::fixture::known_objects},
    plan_cache::reads::capture::CacheRequest,
    plan_capture::cache::{CacheFocus, CacheRead, CacheSelection},
    query_store::identity::query_id_generation,
    safety::{Admission, Owner},
    source_read::logical::RecordedQuery,
};
use culprit_protocol::{CollectionSubject, LocalResourceReadScope};
use futures_util::future::LocalBoxFuture;
use std::collections::VecDeque;

const AT: &str = "2020-01-01T06:02:00Z";

/// Reads a stream to its end as a capture does, and keeps what it sent.
struct Played(ScriptedSession, String);
impl<Header: Send + Sync + 'static, Row: Send + 'static> StreamHolder<Header, Row> for Played {
    type Held = LocalBoxFuture<'static, Captured>;
    fn hold(self, stream: impl StreamDeclaration<Header = Header, Row = Row> + 'static) -> Self::Held {
        Box::pin(async move {
            let mut reader = StreamReader::bind(self.0, stream);
            reader.describe().await.unwrap();
            reader.begin().await.unwrap();
            while !reader.next_batch().await.unwrap().complete {}
            assert!(reader.recheck().await.unwrap().unchanged);
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            Captured { server: self.1, statements: reader.io.sent, sources: Vec::new() }
        })
    }
}

async fn play<D: StreamRequest>(read: &CaptureRead, request: D, mut session: ScriptedSession, source: &str) -> Captured
where
    D::Header: 'static,
    D::Row: 'static,
{
    let budget = crate::capture_budgets::bind(read.limit, &CollectionBudget::default());
    let server = format!("{:?}", session.server);
    session.query_limit = crate::capture_budgets::after_setup(budget.clone()).unwrap().max_queries;
    let opening =
        Opening { subject: CollectionSubject::Database, budget, host: HOST.into(), port: PORT, approval: None };
    let captured = request.declare(opening, Played(session, server)).await;
    Captured { sources: vec![source.into()], ..captured }
}

/// The load of a server, then its database and its clock.
pub(super) fn admitted() -> Vec<Answer> {
    vec![
        (&["sys.dm_db_resource_stats"], vec![pressure()]),
        (
            &["scheduler_population_rows"],
            vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()],
        ),
    ]
}

pub(super) fn in_this_database(row: &Rec) -> Rec {
    replace(row, &[("database_id", Val::Int(7))])
}

pub(in crate::telemetry) async fn catalog(read: &CaptureRead, kind: CatalogRead) -> Vec<Captured> {
    use crate::telemetry::streamed::catalog_script as rows;
    let Admission::State(owners) = read.sql.admission else { panic!("a catalog read proves its owner by its state") };
    // Whether the server has the option for sequential keys, and what it refuses.
    let servers: &[(bool, Option<&'static str>)] = match kind {
        CatalogRead::IndexOperations => &[(true, None), (false, None)],
        // Without a right on the whole server, a login doesn't see how often an index was used.
        CatalogRead::Indexes => &[(true, None), (true, Some("sys.dm_db_index_usage_stats"))],
        _ => &[(true, None)],
    };
    let mut captured = Vec::new();
    for owner in owners {
        let server = match owner {
            Owner::LocalDatabase => Server::Boxed(16),
            _ => Server::AzureDatabase(Availability::NotApplicable),
        };
        for &(sequential, refuses) in servers {
            let mut answers = admitted();
            answers.extend::<[Answer; 6]>([
                (&["AS is_shown"], vec![]),
                (&["sys.dm_user_db_resource_governance"], vec![identity()]),
                (
                    &["AS sequential_option"],
                    vec![culprit_mssql_knowledge::catalog::reads::index_operations::fixture::layout_row(
                        sequential,
                        &[],
                    )],
                ),
                (&["SYSUTCDATETIME()", "AS metadata_visibility"], vec![clock(AT)]),
                (&["AS int) AS edition"], vec![Rec::of(&[("edition", Val::Int(server.edition()))])]),
                (&[], vec![in_this_database(&rows::row(kind))]),
            ]);
            let session = ScriptedSession { objects: objects(kind), refuses, ..server.answering(answers) };
            captured.push(play(read, kind, session, kind.source()).await);
        }
    }
    captured
}

/// Too many for one statement. Another one is there when the parts have come. None for a catalog that asks for none.
fn objects(kind: CatalogRead) -> VecDeque<Vec<Rec>> {
    let Some(one) = known_objects(kind, [&in_this_database(&crate::telemetry::streamed::catalog_script::row(kind))])
    else {
        return VecDeque::new();
    };
    let first = crate::read::integer(&one[0], "object_id").unwrap();
    [51, 52]
        .map(|many| (first..first + many).map(|id| replace(&one[0], &[("object_id", Val::Int(id))])).collect())
        .into()
}

pub(in crate::telemetry) async fn cache(read: &CaptureRead, kind: CacheRead) -> Vec<Captured> {
    use crate::telemetry::streamed::cache_script as rows;
    let writable = (kind != CacheRead::StatementGrants).then_some(true);
    let row = in_this_database(&rows::frame(kind, writable));
    // The answer to a question about single statements names a statement only by its place.
    let named = match kind {
        CacheRead::StatementDefinitions => in_this_database(&rows::frame(CacheRead::Definitions, writable)),
        _ => row.clone(),
    };
    let statement = rows::statement_context(named.clone());
    let layouts = match kind {
        CacheRead::Runtime => vec![vec![], rows::spill_columns()],
        CacheRead::StatementGrants => vec![vec![rows::grant_columns(true)]],
        CacheRead::Definitions | CacheRead::StatementDefinitions | CacheRead::RetainedPlans => vec![vec![]],
    };
    let mut captured = Vec::new();
    for &server in Server::admitted_by(read.sql.admission) {
        let context = owner(server).await;
        let focus = || CacheFocus {
            selected: match kind {
                CacheRead::StatementDefinitions => CacheSelection::Statements(vec![(&statement).into()]),
                _ => CacheSelection::Plan(Box::new(statement.clone())),
            },
            owner: LocalResourceReadScope::from_context(&context.completed(&context).unwrap()).unwrap(),
        };
        let selections: &[bool] = match kind {
            CacheRead::RetainedPlans => &[false, true],
            CacheRead::StatementDefinitions => &[true],
            _ => &[false],
        };
        for (layout, selected) in layouts.iter().flat_map(|layout| selections.iter().map(move |one| (layout, *one))) {
            let mut answers = admitted();
            answers.extend::<[Answer; 6]>([
                (&["AS statements"], rows::ranking(&named)),
                (&["@plans xml"], vec![rows::binding_row(named.clone())]),
                (&["sys.all_columns"], layout.clone()),
                (&["AS last_actual"], vec![rows::feature(1, 1)]),
                (&["LAST_QUERY_PLAN_STATS"], vec![Rec::of(&[("value", Val::Int(1))])]),
                (&[], vec![row.clone()]),
            ]);
            let request = CacheRequest { read: kind, focus: selected.then(&focus) };
            captured.push(play(read, request, server.answering(answers), kind.source()).await);
        }
    }
    captured
}

fn logical_row(kind: LogicalRead) -> Rec {
    match kind {
        LogicalRead::QueryCompilation => culprit_mssql_knowledge::query_store::reads::fixture::compilation_row(),
        LogicalRead::HyperscaleLogComponents => {
            in_this_database(&culprit_mssql_knowledge::query_store::reads::history::fixture::native_row())
        }
    }
}

/// `configured_rate_columns` says whether the server lets this login read the rate that is set.
pub(in crate::telemetry) fn logical_answers(
    server: Server,
    kind: LogicalRead,
    configured_rate_columns: i64,
) -> Vec<Answer> {
    let (row, layout) = (
        logical_row(kind),
        in_this_database(&culprit_mssql_knowledge::query_store::reads::history::fixture::layout_row()),
    );
    let mut answers = admitted();
    answers.extend::<[Answer; 7]>([
        (&["actual_state_desc"], vec![Rec::of(&[("actual_state_desc", Val::Text("READ_WRITE".into()))])]),
        (
            &["AS supported_columns"],
            vec![replace(&layout, &[("configured_rate_columns", Val::Int(configured_rate_columns))])],
        ),
        (&["AS configured_max_log_rate_bps"], vec![row.clone()]),
        (&["sys.dm_user_db_resource_governance"], vec![identity()]),
        (&["SYSUTCDATETIME()", "AS metadata_visibility"], vec![clock(AT)]),
        (&["AS int) AS edition"], vec![Rec::of(&[("edition", Val::Int(server.edition()))])]),
        (&[], vec![row]),
    ]);
    answers
}

pub(in crate::telemetry) async fn logical(read: &CaptureRead, kind: LogicalRead) -> Vec<Captured> {
    let Admission::State(owners) = read.sql.admission else { panic!("this read proves its owner by its state") };
    let mut captured = Vec::new();
    for server in [Server::AzureDatabase(Availability::NotApplicable), Server::Boxed(16)] {
        if matches!(server, Server::Boxed(_)) && !owners.iter().any(|owner| matches!(owner, Owner::LocalDatabase)) {
            continue;
        }
        captured.extend(logical_on(server, read, kind).await);
    }
    captured
}

async fn logical_on(server: Server, read: &CaptureRead, kind: LogicalRead) -> Vec<Captured> {
    let context = owner(server).await;
    let owner = LocalResourceReadScope::from_context(&context.completed(&context).unwrap()).unwrap();
    let mut focuses = vec![(None, 1)];
    if kind == LogicalRead::QueryCompilation {
        let id = crate::read::text(&logical_row(kind), "query_id").unwrap();
        let query = Some(RecordedQuery { id, query_ids: query_id_generation(&context).unwrap() });
        focuses.push((Some(LogicalFocus { owner: owner.clone(), query }), 1));
    }
    // The log components are also read from a server whose configured rate has no readable column.
    focuses.push((Some(LogicalFocus { owner, query: None }), 0));
    let mut captured = Vec::new();
    for (focus, configured_rate_columns) in focuses {
        let answers = logical_answers(server, kind, configured_rate_columns);
        captured.push(play(read, LogicalRequest { read: kind, focus }, server.answering(answers), kind.source()).await);
    }
    captured
}
