//! What a catalog read says about itself when a page or the whole capture runs out of time.
use super::*;
use crate::telemetry::streamed::catalog_script::Catalog;
use culprit_model::{
    error::{ReadStep, StoppedRead, TimeLimit},
    plan::digest,
};
use culprit_mssql_knowledge::{
    catalog::reads::capture::fixture::known_objects,
    reads::{DeclaredRead, Paged, PagedRead, PointRead, ReadVisitor, SelectedRead},
    session::SqlServerSession,
};
use culprit_protocol::CollectionSubject;
use futures_util::future::LocalBoxFuture;
use std::{collections::VecDeque, sync::Mutex, time::Duration};

const ALL: [DeclaredRead; 10] = [
    DeclaredRead::IndexOperations,
    DeclaredRead::Tables,
    DeclaredRead::Indexes,
    DeclaredRead::Statistics,
    DeclaredRead::Columns,
    DeclaredRead::CheckConstraints,
    DeclaredRead::ForeignKeys,
    DeclaredRead::Objects,
    DeclaredRead::Triggers,
    DeclaredRead::Partitions,
];
const FAST: Duration = Duration::from_millis(100);
const NEVER: Duration = Duration::from_secs(60);

/// A server that takes its time for each statement and for each page.
struct SlowServer {
    io: StreamingRead,
    statement: Duration,
    pages: VecDeque<Duration>,
    page_sql: Arc<Mutex<Vec<String>>>,
}
#[async_trait::async_trait]
impl SqlServerSession for SlowServer {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.io.declared_use()
    }
    fn engine(&self) -> culprit_model::Engine {
        self.io.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        tokio::time::sleep(self.statement).await;
        self.io.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.io.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.io.connection_generation()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
impl NativeRead for SlowServer {}
#[async_trait::async_trait]
impl NativeStreamRead for SlowServer {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<()> {
        self.page_sql.lock().unwrap().push(sql.into());
        self.io.begin_stream(sql, parameters, limit).await
    }
    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        tokio::time::sleep(self.pages.pop_front().unwrap()).await;
        self.io.next_batch().await
    }
}

/// Which objects there are: more than the first part has.
fn many_objects(read: DeclaredRead) -> Vec<Rec> {
    let one = known_objects([&read.row()]);
    (1..=51).map(|id| replace(&one[0], &[("object_id", Val::Int(id))])).collect()
}

/// Reads until the first error, closes, and returns the account and the statements that asked for a page.
async fn stopped(
    catalog: DeclaredRead,
    statement: Duration,
    pages: Vec<(Duration, Vec<Rec>)>,
    change: impl Fn(&mut CollectionBudget),
) -> (StoppedRead, Vec<String>) {
    let mut budget = crate::capture_budgets::bounded(catalog.recipe().id, &CollectionBudget::default());
    change(&mut budget);
    catalog.visit(Stopped { catalog, statement, pages, budget }).await
}

struct Stopped {
    catalog: DeclaredRead,
    statement: Duration,
    pages: Vec<(Duration, Vec<Rec>)>,
    budget: CollectionBudget,
}

impl ReadVisitor for Stopped {
    type Output = LocalBoxFuture<'static, (StoppedRead, Vec<String>)>;
    fn point<R: PointRead>(self) -> Self::Output {
        unreachable!("the catalog comes in pages")
    }
    fn paged<R: PagedRead>(self) -> Self::Output {
        let Self { catalog, statement, pages, budget } = self;
        Box::pin(stopped_as(Paged::<R>::default(), catalog, statement, pages, budget))
    }
    fn selected<R: SelectedRead>(self) -> Self::Output {
        unreachable!("the catalog comes in pages")
    }
}

async fn stopped_as<D: StreamRequest<Header: 'static, Row: 'static>>(
    request: D,
    catalog: DeclaredRead,
    statement: Duration,
    pages: Vec<(Duration, Vec<Rec>)>,
    budget: CollectionBudget,
) -> (StoppedRead, Vec<String>) {
    let mut replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock("2020-01-01T06:02:00Z")]),
        Ok(vec![pressure()]),
    ];
    replies.extend(catalog.layout().into_iter().map(Ok));
    replies.extend(pages.iter().map(|_| Ok(vec![pressure()])));
    let (delays, rows): (VecDeque<_>, Vec<_>) = pages.into_iter().unzip();
    let page_sql = Arc::new(Mutex::new(Vec::new()));
    let server = SlowServer {
        io: StreamingRead {
            native: FakeRead::new(replies).with_generation(1),
            batches: rows.into_iter().map(|rows| Ok(ReadBatch { rows, complete: true })).collect(),
            starts: 0,
            pause_batches: false,
        },
        statement,
        pages: delays,
        page_sql: page_sql.clone(),
    };
    let provider = crate::read::scripted::with_stream_reader("fixture.invalid", 1433, server).unwrap();
    let opening = Opening {
        subject: CollectionSubject::Database,
        budget: budget.clone(),
        host: "fixture.invalid".into(),
        port: 1433,
        approval: None,
        kept_failures: Default::default(),
    };
    let session = ReadSession::new(provider.pool.clone(), budget);
    let mut reader = request.declare(opening, OnSession(session));
    let error = async {
        reader.describe().await?;
        reader.begin().await?;
        while !reader.next_batch().await?.complete {}
        reader.recheck().await
    }
    .await
    .map(|_| ())
    .unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut, "{catalog:?}: {error:?}");
    let _ = reader.close().await;
    let sent = page_sql.lock().unwrap().clone();
    (reader.stopped_read().unwrap(), sent)
}

fn times(read: &StoppedRead) -> Vec<(ReadStep, u64)> {
    read.steps.iter().map(|time| (time.step, time.elapsed_ms.round() as u64)).collect()
}

#[tokio::test(start_paused = true)]
async fn every_catalog_names_the_page_that_ran_out_of_time() {
    for read in ALL {
        let (account, sent) = stopped(read, FAST, vec![(NEVER, vec![])], |_| {}).await;
        assert_eq!((account.step, account.page), (Some(ReadStep::Page), Some(1)), "{read:?}");
        assert_eq!(account.limit, Some(TimeLimit::Statement), "{read:?}");
        let statement = account.statement.as_ref().unwrap();
        assert_eq!(statement.template_id, digest(sent.last().unwrap().as_bytes()), "{read:?}");
        assert_eq!(statement.first_row_ms, None, "the server hadn't begun to answer");
        // Each statement before the rows takes as long as the others.
        let described = 400 + 100 * read.layout().len() as u64;
        assert_eq!(times(&account)[0], (ReadStep::Describe, described), "{read:?}");
        // The look at the load, the statement's second and the grace that a stop gets.
        let (step, took) = times(&account)[1];
        assert!(step == ReadStep::Page && (1_100..2_100).contains(&took), "{read:?}: {took}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_later_page_is_counted_and_its_limit_told_apart() {
    for read in [DeclaredRead::Tables, DeclaredRead::Indexes] {
        let pages = || vec![(FAST, many_objects(read)), (FAST, vec![]), (NEVER, vec![])];
        let (account, sent) = stopped(read, FAST, pages(), |_| {}).await;
        assert_eq!((account.page, account.limit), (Some(3), Some(TimeLimit::Statement)), "{read:?}");
        assert_eq!(sent.len(), 3);
        assert_eq!(account.statement.unwrap().template_id, digest(sent[2].as_bytes()));

        // With less time left for the whole capture than a statement may take, that limit is the one it runs into.
        let (account, _) = stopped(read, FAST, vec![(NEVER, vec![])], |budget| budget.total_timeout_ms = 1_200).await;
        assert_eq!((account.page, account.limit), (Some(1), Some(TimeLimit::Capture)), "{read:?}");
        assert!(account.statement.is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn a_capture_without_time_for_another_statement_names_none() {
    let read = DeclaredRead::Tables;
    let described = 400 + 100 * read.layout().len() as u32;
    let (account, sent) = stopped(read, FAST, vec![(FAST, vec![])], |budget| budget.total_timeout_ms = described).await;
    assert_eq!((account.step, account.limit), (Some(ReadStep::Page), Some(TimeLimit::Capture)));
    assert_eq!((account.statement, sent.len()), (None, 0));
}
