//! The waits and pages that each declared page read finds on a scripted server.
use super::{holders::holder_lookup, writers::writer_lookup, *};
use crate::value::Rec;
use culprit_mssql_knowledge::activity::reads::held::fixture::{details, metadata, running};
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::page_wait;
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::{header, healthy_resources, participant};
use culprit_mssql_knowledge::activity::reads::held::page_targets::shared_tempdb::fixture::{tempdb, tempdb_header};
use culprit_mssql_knowledge::catalog::reads::index_operations::fixture::layout_row;
use culprit_mssql_knowledge::catalog::reads::index_operations::targeted::fixture::point_row;
use culprit_mssql_knowledge::{capture_recipes::Selects, focused_recipe::MssqlFocusedRecipeKind};

const PAGES: usize = 8;
const TEMPDB_PAGE: &str = "2:1:4144";

/// Which of its waits a server shows: that of the request, or that of a task when its request waits elsewhere.
#[derive(Clone, Copy)]
enum Waiting {
    Request,
    Task,
}

impl Waiting {
    const ALL: [Self; 2] = [Self::Request, Self::Task];

    fn row(self, session: i64, address: &str) -> Rec {
        match self {
            Self::Request => page_wait(session, "PAGELATCH_EX", address),
            Self::Task => {
                let task = culprit_mssql_knowledge::activity::reads::held::page_targets::task_waits::fixture::task_row(
                    &format!("{session:016X}"),
                    1,
                );
                let columns = task.columns().filter(|(name, _)| name.starts_with("task_"));
                let task = columns.map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
                let own =
                    [("task_session_id", Val::Int(session)), ("task_resource_description", Val::Text(address.into()))];
                replace(&replace(&page_wait(session, "CXCONSUMER", ""), &task), &own)
            }
        }
    }

    /// The second look at waits that the server still shows.
    fn checked(self, waits: &[Rec]) -> Answer {
        match self {
            Self::Request => (&["/activity/row"], numbered(waits, participant)),
            Self::Task => (
                &["@tasks.nodes("],
                numbered(
                    waits,
                    culprit_mssql_knowledge::activity::reads::held::page_targets::task_waits::fixture::checked,
                ),
            ),
        }
    }
}

fn numbered(rows: &[Rec], build: fn(usize, &Rec) -> Rec) -> Vec<Rec> {
    rows.iter().enumerate().map(|(index, row)| build(index, row)).collect()
}

/// One wait for each page, and each page in its own partition, so each takes one part of the index statement.
fn database_pages(server: Server, pages: usize, waiting: Waiting) -> Vec<Answer> {
    let numbered = |build: fn(i64) -> Rec| (0..pages as i64).map(build).collect::<Vec<_>>();
    let waits: Vec<_> = (0..pages as i64).map(|page| waiting.row(42 + page, &format!("7:1:{}", 4144 + page))).collect();
    let partition = |page| ("catalog_partition_number", Val::Int(1 + page));
    let headers = (0..pages as i64).map(|page| replace(&header(page as usize, 4144 + page), &[partition(page)]));
    let points = numbered(|page| {
        replace(&point_row(), &[("target_ordinal", Val::Int(page)), ("partition_number", Val::Int(1 + page))])
    });
    vec![
        (&["sys.dm_db_page_info("], headers.collect()),
        (&["@operational_id"], vec![layout_row(true, &[])]),
        (&["sys.dm_db_index_operational_stats("], points),
        (&["sys.dm_exec_sql_text("], vec![details(0, "UPDATE dbo.orders SET total=1")]),
        (&["sys.dm_db_resource_stats"], vec![healthy_resources()]),
        waiting.checked(&waits),
        (&["sys.dm_exec_requests"], waits.iter().map(|wait| server.reports(wait)).collect()),
    ]
}

fn tempdb_page(server: Server, waiting: Waiting) -> Vec<Answer> {
    let wait = waiting.row(42, TEMPDB_PAGE);
    vec![
        (&["sys.dm_db_page_info("], vec![tempdb_header(0)]),
        (&["tempdb_database_id", "<file id="], vec![tempdb(Some(1))]),
        (&["tempdb_database_id"], vec![tempdb(None)]),
        (&["sys.dm_exec_sql_text("], vec![details(0, "INSERT dbo.work VALUES(1)")]),
        waiting.checked(std::slice::from_ref(&wait)),
        (&["sys.dm_exec_requests"], vec![server.reports(&wait)]),
    ]
}

/// What an earlier capture of all waits kept. The focused reads start from it.
async fn earlier(session: ScriptedSession, population: PagePopulation) -> PagePopulationRead {
    let options = ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint };
    let reader = ActivityReader::new(session, options, HOST.into(), PORT);
    let mut capture = HeldCapture::new(reader, population);
    let captured = capture.observe().await.unwrap();
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    captured
}

fn sources(captured: &PagePopulationRead) -> Vec<String> {
    vec![captured.coverage().unwrap().source]
}

pub(in crate::telemetry::held::tests) async fn population(read: &CaptureRead, server: Server) -> Vec<Captured> {
    let shared = matches!(read.subjects, [RecipeSubject::Shared(_)]);
    let mut captures = Vec::new();
    match read.selects {
        // A focused read asks for the one request again, so it never looks at tasks.
        Selects::Focused(MssqlFocusedRecipeKind::PageWait) if shared => {
            // A request of the connected database waited for the page, so its database is the origin.
            let pages = server.answering(database_pages(server, 1, Waiting::Request));
            let mut lookup = wait_lookup(&earlier(pages, PagePopulation::Database).await);
            lookup.resource.native.id = TEMPDB_PAGE.into();
            let request =
                PagePopulation::Focused { lookup: Box::new(lookup), shared: Some(Box::new(instance(server).await)) };
            let answers = server.answering(tempdb_page(server, Waiting::Request));
            captures.push(capture(read, request, answers, sources).await);
        }
        Selects::Focused(MssqlFocusedRecipeKind::PageWait) => {
            let answers = || server.answering(database_pages(server, 1, Waiting::Request));
            let original = earlier(answers(), PagePopulation::Database).await;
            let request = PagePopulation::Focused { lookup: Box::new(wait_lookup(&original)), shared: None };
            captures.push(capture(read, request, answers(), sources).await);
        }
        Selects::Focused(_) => {
            for (pages, waiting) in every_population() {
                let answers = || server.answering(database_pages(server, pages, waiting));
                let original = earlier(answers(), PagePopulation::Database).await;
                let requests = original.snapshot.observations.iter().map(|page| ActivityRequestSelector {
                    key: page.request.key.clone(),
                    statement_identity: page.request.statement_identity.clone().unwrap(),
                });
                let requests: Vec<_> = requests.collect();
                let request = || PagePopulation::Paired {
                    original: Box::new(original.context.clone()),
                    requests: requests.clone(),
                };
                captures.push(capture(read, request(), answers(), sources).await);
                // Without the right to see tasks, the requests are asked for alone.
                if matches!(waiting, Waiting::Request) {
                    let mut refusing = answers();
                    refusing.refuses = Some("sys.dm_os_waiting_tasks");
                    captures.push(capture(read, request(), refusing, sources).await);
                }
            }
        }
        _ if shared => {
            for waiting in Waiting::ALL {
                let request = PagePopulation::SharedTempdb(instance(server).await.0);
                captures.push(capture(read, request, server.answering(tempdb_page(server, waiting)), sources).await);
            }
        }
        _ => {
            for (pages, waiting) in every_population() {
                let session = server.answering(database_pages(server, pages, waiting));
                captures.push(capture(read, PagePopulation::Database, session, sources).await);
            }
        }
    }
    captures
}

fn every_population() -> impl Iterator<Item = (usize, Waiting)> {
    (1..=PAGES).flat_map(|pages| Waiting::ALL.map(|waiting| (pages, waiting)))
}

/// The holder runs another statement than the waiting task.
const HOLDER: &str = "CD12";

pub(in crate::telemetry::held::tests) async fn page_holders(read: &CaptureRead, server: Server) -> Captured {
    let task = culprit_mssql_knowledge::activity::reads::held::page_targets::holders::fixture::task_row();
    let answers = || {
        let point = culprit_mssql_knowledge::activity::reads::held::page_targets::holders::fixture::point(
            &task,
            &[running(&metadata(43), HOLDER)],
        );
        let checked = culprit_mssql_knowledge::activity::reads::held::page_targets::holders::fixture::point(&task, &[]);
        let mut answers: Vec<Answer> = vec![
            (&["holder_task_address"], point.iter().map(|row| server.reports(row)).collect()),
            (&["@tasks.nodes("], checked),
            (&["sys.dm_exec_sql_text(", HOLDER], vec![details(0, "INSERT dbo.orders(id) VALUES(7)")]),
            (&["sys.dm_exec_requests", "sys.dm_os_waiting_tasks"], vec![server.reports(&task)]),
        ];
        answers.extend(database_pages(server, 1, Waiting::Task));
        server.answering(answers)
    };
    let original = earlier(answers(), PagePopulation::Database).await;
    let request = HolderRequest { lookup: holder_lookup(&original), wire_size: holders::wire_size };
    capture(read, request, answers(), |captured| vec![captured.coverage().source]).await
}

pub(in crate::telemetry::held::tests) async fn page_writers(read: &CaptureRead, server: Server) -> Captured {
    let original =
        earlier(server.answering(database_pages(server, 1, Waiting::Request)), PagePopulation::Database).await;
    let request = WriterRequest { lookup: writer_lookup(&original), wire_size: writers::wire_size };
    let (writer, wait) = (metadata(43), page_wait(42, "PAGELATCH_EX", "7:1:4144"));
    let points = [
        culprit_mssql_knowledge::activity::reads::held::page_targets::writers::fixture::metadata_point(0, &writer),
        culprit_mssql_knowledge::activity::reads::held::page_targets::writers::fixture::metadata_point(1, &wait),
    ];
    let mut answers: Vec<Answer> = vec![
        (
            &["<writers>"],
            vec![culprit_mssql_knowledge::activity::reads::held::page_targets::writers::fixture::payload(
                culprit_mssql_knowledge::activity::reads::held::page_targets::writers::fixture::STATEMENT,
                &culprit_mssql_knowledge::activity::reads::held::page_targets::writers::fixture::write_plan(),
            )],
        ),
        (&["/activity/row", "native_observed_at"], points.iter().map(|row| server.reports(row)).collect()),
        (&["/activity/row", "session=\"43\""], vec![participant(0, &writer), participant(1, &wait)]),
    ];
    answers.extend(database_pages(server, 1, Waiting::Request));
    capture(read, request, server.answering(answers), |captured| vec![captured.coverage().source]).await
}
