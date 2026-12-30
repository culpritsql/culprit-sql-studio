//! Plays the reads of the table against the servers that their declarations recorded, and changes the server while a read is
//! going. So what a form promises holds for every read of it, also for the next one.
use super::*;
use crate::{
    activity::reads::held::database_context::fixture::epoch_fields,
    capture_recipes::CaptureLimit,
    row::{NativeRow, Val, replace},
    session::{FrozenDeclaration, Opening, ReadResult, SqlServerSession},
    sql_parameter::SqlParameter,
    test_support::{
        self,
        recorded::{Asked, OnlyRead, Recorded},
        saved::{Fact, Source},
    },
};
use culprit_model::{Result, SourceState, error::SourceRefusal};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, NativeReadContext, SourcePartition, SourceShutdown,
    collector_fleet::MissingIdentity, recipes::ReadUse,
};
use std::{ops::Range, pin::Pin};

/// What the server says in these statements, instead of what it recorded.
#[derive(Clone)]
struct Says(Range<usize>, &'static str, Val);

/// The statements of one capture. The server and the connection can change while they go.
struct Session<'a> {
    server: &'a Recorded,
    asked: Asked,
    /// `None` if nobody knows which connection it is.
    generation: Option<u64>,
    /// After so many statements the connection is lost, and the next one gets another.
    lost_after: usize,
    says: Vec<Says>,
    /// Whether a row had one of these columns.
    said: bool,
}

impl<'a> Session<'a> {
    fn new(server: &'a Recorded) -> Self {
        Self { server, asked: Asked::default(), generation: Some(1), lost_after: usize::MAX, says: vec![], said: false }
    }

    fn saying(server: &'a Recorded, says: impl IntoIterator<Item = Says>) -> Self {
        Self { says: says.into_iter().collect(), ..Self::new(server) }
    }

    fn sent(&self) -> usize {
        self.asked.sent.len()
    }
}

#[async_trait::async_trait]
impl SqlServerSession for Session<'_> {
    fn declared_use(&self) -> ReadUse {
        ReadUse::EVERYTHING
    }

    fn engine(&self) -> culprit_model::Engine {
        test_support::engine()
    }

    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        Ok(self.query_results(sql, parameters, &[limit]).await?.remove(0))
    }

    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        limits: &[usize],
    ) -> ReadResult<Vec<Vec<NativeRow>>> {
        let statement = self.sent();
        if statement == self.lost_after {
            self.generation = self.generation.map(|lost| lost + 1);
        }
        let mut results = self.server.answer(&mut self.asked, None, sql, &parameters, limits)?;
        for Says(_, column, value) in self.says.iter().filter(|says| says.0.contains(&statement)) {
            for row in results.iter_mut().flatten() {
                self.said |= row.get(column).is_some();
                *row = replace(row, &[(column, value.clone())]);
            }
        }
        Ok(results)
    }

    fn queries(&self) -> u32 {
        self.sent() as u32
    }

    fn connection_generation(&self) -> Option<u64> {
        self.generation.filter(|_| self.sent() != self.lost_after)
    }

    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
}

/// A capture that its server answered.
struct Taken<Frame> {
    frame: Frame,
    /// How many statements it took, before the server had to prove itself again.
    statements: usize,
    confirmed: Result<bool>,
}

fn opening<R: Listed>(server: &Recorded) -> Opening {
    let (CaptureLimit::Source(bound) | CaptureLimit::Inclusive(bound) | CaptureLimit::List(bound)) = R::RECIPE.limit;
    Opening {
        subject: server.subject.clone(),
        budget: bound(&CollectionBudget::default()),
        host: "fixture.invalid".into(),
        port: 1433,
        approval: None,
    }
}

async fn take<Request: FrozenRequest>(
    request: Request,
    opening: Opening,
    io: &mut Session<'_>,
) -> Result<Taken<<Request::Capture as FrozenDeclaration>::Frame>> {
    let mut capture = request.capture(opening)?;
    let frame = capture.observe(io).await?;
    let statements = io.sent();
    Ok(Taken { frame, statements, confirmed: capture.verify(io).await })
}

/// Whether somebody may publish the rows.
fn counts<Frame>(taken: &Result<Taken<Frame>>) -> bool {
    matches!(taken, Ok(Taken { confirmed: Ok(true), .. }))
}

type Played = Pin<Box<dyn Future<Output = ()>>>;

/// Plays each read whose rows all come at one point.
struct Points;

impl ReadVisitor for Points {
    type Output = Played;

    fn point<R: PointRead>(self) -> Played {
        Box::pin(async {
            for server in &Recorded::of(R::NAME.recipe()) {
                rows_come_from_one_proven_owner::<R>(server).await;
                a_row_of_another_database_ends_the_read::<R>(server).await;
                a_copy_that_hides_its_start_answers_for_its_own_time::<R>(server).await;
            }
        })
    }

    fn paged<R: PagedRead>(self) -> Played {
        Box::pin(async {})
    }

    fn selected<R: SelectedRead>(self) -> Played {
        Box::pin(async {})
    }
}

const ANOTHER_DATABASE: &str = "30000000-0000-0000-0000-000000000003";

async fn rows_come_from_one_proven_owner<R: PointRead>(server: &Recorded) {
    let on = format!("{} on {:?}", R::RECIPE.id.name(), server.product);
    let ask = async |io: &mut Session<'_>| take(Point::<R>::default(), opening::<R>(server), io).await;

    let mut io = Session::new(server);
    let taken = ask(&mut io).await.unwrap_or_else(|error| panic!("{on}: {error:?}"));
    let (statements, all) = (taken.statements, io.sent());
    assert!(matches!(taken.confirmed, Ok(true)), "{on}: {:?}", taken.confirmed);
    let RowsFrame { target, partition, window, database_writable, coverage, rows } = taken.frame;
    let whole = matches!(coverage.state, SourceState::Collected | SourceState::Empty);
    assert_eq!(whole, coverage.complete_scope, "{on}: {coverage:?}");
    // A server can have more than one answer has room for. Then the answer says since when it has everything.
    let says_where_it_ends = coverage.state == SourceState::Partial && coverage.unread_log.is_some();
    let is_known = whole || says_where_it_ends || coverage.state == SourceState::NotApplicable;
    assert!(is_known, "{on}: {coverage:?}");
    let names_the_process =
        matches!(R::PROOF, Proof::Database(_)) && matches!(partition, SourcePartition::InstanceLocal { .. });
    let context = NativeReadContext {
        target,
        partition,
        observed_from: window.observed_from.to_string(),
        observed_until: window.observed_until.to_string(),
        database_writable,
    };
    let source = Source::snapshot(context, R::DATASET, R::SAVED.source, coverage.records, true);
    for row in rows {
        let fact: Fact = R::into_fact(row);
        assert!(fact.fits_ordinary_snapshot(R::DATASET, &source), "{on} has a row that doesn't fit its own capture");
    }

    // Only the connection says that the process of a database is still the same. An instance says when it started, and a
    // database of Azure names no process.
    if names_the_process {
        for lost_after in 1..all {
            let taken = ask(&mut Session { lost_after, ..Session::new(server) }).await;
            assert!(!counts(&taken), "{on} has another connection after statement {lost_after} of {all}");
        }
    }
    let ends_as_another =
        [("started_at_ticks", Val::Int(1)), ("physical_incarnation", Val::Text(ANOTHER_DATABASE.into()))]
            .map(|(column, value)| Says(statements..all, column, value));
    assert!(!counts(&ask(&mut Session::saying(server, ends_as_another)).await), "{on} ends as another server");

    let of_another = match R::PROOF {
        Proof::Database(_) => Recorded::of(DeclaredRead::MemoryFailures.recipe()).remove(0).subject,
        Proof::Server => CollectionSubject::Database,
    };
    assert!(Point::<R>::default().capture(Opening { subject: of_another, ..opening::<R>(server) }).is_err(), "{on}");

    if R::RECIPE.without_rights == WithoutRights::ObjectsHidden && whole {
        let hidden = |statements| Session::saying(server, [Says(statements, "metadata_visibility", Val::Int(0))]);
        let taken = ask(&mut hidden(statements - 1..statements)).await.unwrap();
        assert_eq!(taken.frame.coverage.state, SourceState::Partial, "{on} loses the right while it reads");
        assert!(taken.frame.coverage.missing_right.is_some() && !taken.frame.coverage.complete_scope, "{on}");
        let mut io = hidden(0..usize::MAX);
        let taken = ask(&mut io).await.unwrap();
        assert_eq!(taken.frame.coverage.state, SourceState::Unavailable, "{on} never had the right");
        assert!(taken.statements < statements, "{on} asks for what it can't see");
    }
}

/// The owner proved itself before and after the rows. Only the number in a row says that the statement in between was about
/// the same database. Azure SQL Database shows a login no other one, and a server has rows of all of them.
async fn a_row_of_another_database_ends_the_read<R: PointRead>(server: &Recorded) {
    if !matches!(R::PROOF, Proof::Database(_)) || server.product.edition() == 5 {
        return;
    }
    let on = format!("{} on {:?}", R::RECIPE.id.name(), server.product);
    let mut io = Session::new(server);
    let statements = take(Point::<R>::default(), opening::<R>(server), &mut io).await.unwrap().statements;
    let proof = io.sent() - statements;
    let mut named = 0;
    for statement in proof..statements {
        let another = Says(statement..statement + 1, "database_id", Val::Int(RECORDED_DATABASE + 1));
        let mut io = Session::saying(server, [another]);
        let taken = take(Point::<R>::default(), opening::<R>(server), &mut io).await;
        assert!(!io.said || taken.is_err(), "{on} keeps rows of another database from statement {statement}");
        named += u32::from(io.said);
    }
    assert!(named > 0, "{on}: no row says which database it's from");
}

/// Each readable copy has its own requests and counters. In an elastic pool it hides its start from most logins. Then it says
/// which copy it is, and nobody may compare its rows with later ones.
async fn a_copy_that_hides_its_start_answers_for_its_own_time<R: PointRead>(server: &Recorded) {
    let on = format!("{} on a copy of {:?}", R::RECIPE.id.name(), server.product);
    let copy = server.read_only(OnlyRead::IsACopy);
    let ask = async |io: &mut Session<'_>| take(Point::<R>::default(), opening::<R>(&copy), io).await;
    // Some have an answer only on the primary, and some belong to the whole server.
    let Ok(whole) = ask(&mut Session::new(&copy)).await else { return };
    if server.product.edition() != 5 || whole.frame.partition.member().is_none() {
        return;
    }
    let hidden = epoch_fields(false).into_iter().map(|(column, value)| Says(0..usize::MAX, column, value));
    let taken = ask(&mut Session::saying(&copy, hidden)).await;
    // A pool goes on for longer than a copy, and rows of two copies would look like one series.
    if copy.subject != CollectionSubject::Database {
        let refusal = taken.err().and_then(|error| error.diagnostic().and_then(|said| said.refusal.clone()));
        let role =
            SourceRefusal::MissingRight { rights: vec!["##MS_ServerStateReader##".into()], every_read_asks: None };
        assert_eq!(refusal, Some(role), "{on}");
        return;
    }
    let taken = taken.unwrap_or_else(|error| panic!("{on}: {error:?}"));
    assert!(matches!(taken.confirmed, Ok(true)), "{on}: {:?}", taken.confirmed);
    let (seen, coverage) = (whole.frame.coverage, taken.frame.coverage);
    assert_eq!((whole.frame.partition.hidden_part(), &seen.unplaced), (None, &None), "{on}");
    assert_eq!(taken.frame.partition.hidden_part(), Some(MissingIdentity::Epoch), "{on}");
    let has_read = seen.state != SourceState::NotApplicable;
    assert_eq!(coverage.unplaced.is_some(), has_read, "{on}: {coverage:?}");
    assert_eq!((coverage.complete_scope, coverage.records), (false, seen.records), "{on}: {coverage:?}");
}

#[tokio::test]
async fn a_point_read_counts_only_if_its_rows_are_from_the_owner_that_proved_itself() {
    for read in DeclaredRead::ALL {
        read.visit(Points).await;
    }
    // The next read is made like the one of the trial.
    let next = CaptureRead::declared::<trial::SecurityPredicates>();
    let servers = Recorded::as_tried(&next, &const { Tried::read::<trial::SecurityPredicates>() });
    assert!(servers.iter().any(|server| server.product.edition() != 5));
    for server in &servers {
        a_row_of_another_database_ends_the_read::<trial::SecurityPredicates>(server).await;
    }
}

#[tokio::test]
async fn the_read_of_the_trial_saves_what_it_says() {
    use culprit_protocol::declared_reads::test_support::Decisions;
    let next = CaptureRead::declared::<trial::SecurityPredicates>();
    let mut decisions = Decisions::default();
    let server = Recorded::as_tried(&next, &const { Tried::read::<trial::SecurityPredicates>() }).remove(0);
    let (request, opening) =
        (Point::<trial::SecurityPredicates>::default(), opening::<trial::SecurityPredicates>(&server));
    let rows = take(request, opening, &mut Session::new(&server)).await.unwrap().frame.rows;
    let captured = serde_json::to_value(rows).unwrap();
    decisions.played(next.id, trial::SecurityPredicates::saves(), &server.everything_said(), vec![captured]);
    assert_eq!(decisions.broken([next.id]), [""; 0]);
}

/// Plays each read about an object.
struct Objects;

impl ReadVisitor for Objects {
    type Output = Played;

    fn point<R: PointRead>(self) -> Played {
        Box::pin(async {})
    }

    fn paged<R: PagedRead>(self) -> Played {
        Box::pin(async {})
    }

    fn selected<R: SelectedRead>(self) -> Played {
        Box::pin(async {
            for server in &Recorded::of(R::NAME.recipe()) {
                rows_are_about_one_object_of_one_process::<R>(server).await;
            }
        })
    }
}

/// Every recorded server has the same time. This is a second later.
const LATER: &str = "2020-01-01T06:00:01Z";

async fn rows_are_about_one_object_of_one_process<R: SelectedRead>(server: &Recorded) {
    let on = format!("{} on {:?}", R::RECIPE.id.name(), server.product);
    let ask = async |io: &mut Session<'_>| take(Selected::<R>(R::recorded_target()), opening::<R>(server), io).await;

    let mut io = Session::new(server);
    let taken = ask(&mut io).await.unwrap_or_else(|error| panic!("{on}: {error:?}"));
    let (statements, all) = (taken.statements, io.sent());
    assert!(matches!(taken.confirmed, Ok(true)), "{on}: {:?}", taken.confirmed);
    is_saved_as_one_capture_of_its_object(taken.frame);
    let azure = server.product.edition() == 5;
    // It asks for the object once more, and then for the server as it did before its own first statement. Only the first
    // time it has to find out that it's Azure.
    let proof = all - statements - 1 + usize::from(azure);

    let has_asked = |view: &str| io.asked.sent.iter().any(|sent| sent.sql.contains(view));
    assert_eq!(
        [has_asked("sys.dm_db_resource_stats"), has_asked("scheduler_population_rows")],
        [azure, !azure],
        "{on} looks at the load of another product"
    );

    for lost_after in 1..all {
        let taken = ask(&mut Session { lost_after, ..Session::new(server) }).await;
        assert!(!counts(&taken), "{on} has another connection after statement {lost_after} of {all}");
        assert!(taken.is_err() || lost_after > statements, "{on} gives rows of two connections");
    }

    // Without a server that proved itself it asks nothing about the object.
    let unproven = [
        Session { generation: None, ..Session::new(server) },
        Session { generation: Some(0), ..Session::new(server) },
        Session::saying(server, [Says(0..all, "updateability", Val::Null)]),
        Session::saying(
            server,
            ["selected_database_id", "catalog_database_id"].map(|column| Says(0..all, column, Val::Int(8))),
        ),
    ];
    for (which, mut io) in unproven.into_iter().enumerate() {
        assert!(ask(&mut io).await.is_err(), "{on}: {which}");
        assert_eq!(io.sent(), proof, "{on}: {which}");
    }

    if azure {
        knows_its_database_where_the_server_hides_itself::<R>(server, &on, statements..all).await;
    }

    let later = |statements| Says(statements, "observed_at", Val::Text(LATER.into()));
    for (says, confirmed, why) in [
        (later(statements - 1..all), true, "time went on"),
        (later(statements - 1..statements), false, "the object was asked before the rows were there"),
        (later(statements..statements + 1), false, "the server proved itself before the object did"),
    ] {
        let taken = ask(&mut Session::saying(server, [says])).await.unwrap();
        assert_eq!(taken.confirmed.ok(), Some(confirmed), "{on}: {why}");
    }

    // The login sees the whole server or not, and that has to stay so.
    let mut kept = 0;
    for value in [0, 1] {
        let wide = Says(statements + 1..all, "database_wide", Val::Int(value));
        kept += u32::from(counts(&ask(&mut Session::saying(server, [wide])).await));
    }
    assert_eq!(kept, 1, "{on}");
}

/// An elastic pool shows the start of its server only to a server role. The connection proves that one server answered, and
/// the database has an ID of its own. A copy has the same one, so it has to say which one it is, but not since when it runs.
async fn knows_its_database_where_the_server_hides_itself<R: SelectedRead>(
    server: &Recorded,
    on: &str,
    proof_at_the_end: Range<usize>,
) {
    let ask = async |io: &mut Session<'_>| take(Selected::<R>(R::recorded_target()), opening::<R>(server), io).await;
    let hidden = |statements: Range<usize>| {
        epoch_fields(false).into_iter().map(move |(column, value)| Says(statements.clone(), column, value))
    };
    let always = 0..usize::MAX;
    let nameless = Says(always.clone(), "replica_id", Val::Null);
    for says in [hidden(always.clone()).collect::<Vec<_>>(), hidden(always.clone()).chain([nameless]).collect()] {
        let taken = ask(&mut Session::saying(server, says)).await.unwrap_or_else(|error| panic!("{on}: {error:?}"));
        assert!(matches!(taken.confirmed, Ok(true)), "{on}: {:?}", taken.confirmed);
        assert!(taken.frame.context.names_only_its_database(), "{on}: {:?}", taken.frame.context);
        is_saved_as_one_capture_of_its_object(taken.frame);
    }

    let taken = ask(&mut Session::saying(server, hidden(proof_at_the_end))).await;
    assert!(!counts(&taken), "{on} ends without the start that it began with");

    let copy = |replica_id: Val| {
        [
            ("updateability", Val::Text("READ_ONLY".into())),
            ("database_edition", Val::Text("Hyperscale".into())),
            ("replica_id", replica_id),
        ]
        .map(|(column, value)| Says(always.clone(), column, value))
    };
    let named = || copy(Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()));
    if !counts(&ask(&mut Session::saying(server, named())).await) {
        return;
    }
    let taken = ask(&mut Session::saying(server, hidden(always.clone()).chain(named()))).await.unwrap();
    assert!(matches!(taken.confirmed, Ok(true)), "{on}: {:?}", taken.confirmed);
    assert_eq!(taken.frame.context.partition.hidden_part(), Some(MissingIdentity::Epoch), "{on}");
    is_saved_as_one_capture_of_its_object(taken.frame);

    let refused = ask(&mut Session::saying(server, hidden(always.clone()).chain(copy(Val::Null)))).await.err();
    let refusal = refused.unwrap().diagnostic().and_then(|diagnostic| diagnostic.refusal.clone());
    assert!(matches!(&refusal, Some(SourceRefusal::HiddenServer { .. })), "{on}: {refusal:?}");
}

fn is_saved_as_one_capture_of_its_object<R: SelectedRead>(frame: SelectedFrame<R>) {
    let SelectedFrame { context, target, answer: Answer { seen, coverage, rows } } = frame;
    let scope: Fact = R::into_scope(Box::new(target.clone()), seen, context.database_writable.unwrap());
    let selection: Fact = R::into_selection(Box::new(target));
    let another = serde_json::to_string(&selection).unwrap().replace("\"object_id\":100", "\"object_id\":101");
    let another: Fact = serde_json::from_str(&another).unwrap();
    assert!(another != selection);
    assert!(scope.answers_selection(&selection) && !scope.answers_selection(&another));

    let mut source = Source::snapshot(context, R::DATASET, R::SAVED.source, coverage.records, true).scoped(scope);
    source.snapshot.sources = vec![coverage];
    assert!(selected::is_of::<R, _>(&source));
    let read = original::<R, _>(&source).unwrap();
    assert!(rows.iter().all(|row| read.contains(row)));
    source.snapshot.dataset = DatasetFields::Operational;
    assert!(original::<R, _>(&source).is_err(), "its scope is about another dataset");
}

#[tokio::test]
async fn a_selected_read_counts_only_if_its_object_is_in_the_process_that_proved_itself() {
    for read in DeclaredRead::ALL {
        read.visit(Objects).await;
    }
}
