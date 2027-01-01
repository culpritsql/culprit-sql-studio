//! What a question about compiles and an export of them keep of the rows that SQL Server sends, and what they say about
//! the others.
use super::*;
use crate::{
    activity::reads::held::database_context,
    instance::fixture::{epoch, metadata},
    query_store::{
        compilation::{baseline::compilation_context_is_valid, compilation_owner},
        reads::fixture::compilation_row,
    },
    resources::reads::history::fixture::{instance_pressure_row, latest_row},
    row::{Val, lacks, replace},
    session::{StreamDeclaration, scripted::FakeRead},
};
use culprit_model::{UnplacedAnswer, error::SourceRefusal};
use culprit_protocol::{NativeReadContext, QueryIdGeneration, source_read::SameAs};

const HOST: &str = "fixture.invalid";
const PORT: u16 = 1433;

const BEFORE: &str = "2020-01-01T08:01:00Z";
const AFTER: &str = "2020-01-01T08:01:01Z";
const ENTERPRISE: i64 = 3;
const AZURE: i64 = 5;

type Answers = Vec<crate::session::ReadResult<Vec<NativeRow>>>;

fn one(name: &str, value: Val) -> Vec<NativeRow> {
    vec![NativeRow::of(&[(name, value)])]
}

fn clock(at: &str) -> Vec<NativeRow> {
    vec![NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(1))])]
}

/// What a server says about itself and its database.
fn authority(edition: i64, at: &str) -> Answers {
    let at = [("observed_at", Val::Text(at.into()))];
    let database = vec![replace(&database_context::fixture::row(edition), &at)];
    if edition == AZURE {
        return vec![Ok(database)];
    }
    vec![Ok(vec![replace(&metadata(), &at)]), Ok(vec![epoch(100)]), Ok(database)]
}

fn calm(edition: i64) -> Vec<NativeRow> {
    if edition != AZURE {
        return vec![instance_pressure_row()];
    }
    let idle = ["avg_instance_cpu_percent", "max_worker_percent", "avg_data_io_percent", "avg_log_write_percent"];
    vec![replace(&latest_row("2020-01-01T06:01:30Z"), &idle.map(|name| (name, Val::Float(10.0))))]
}

/// The incident comes from this server. A failed run also names its query.
async fn focus(edition: i64, id: Option<&str>) -> LogicalFocus {
    let mut answers = authority(edition, BEFORE);
    if edition == AZURE {
        answers.insert(0, Ok(vec![crate::local_source::fixture::azure_platform()]));
    }
    let context = Context::read(&mut FakeRead::new(answers), HOST, PORT).await.unwrap();
    let query_ids = query_id_generation(&context).unwrap();
    LogicalFocus {
        owner: LocalResourceReadScope::from_context(&context.completed(&context).unwrap()).unwrap(),
        query: id.map(|id| RecordedQuery { id: id.into(), query_ids }),
    }
}

#[derive(Clone, Copy)]
enum Asked {
    /// The one query of a failed run.
    Query,
    AfterACompileWait,
    Export,
}

#[derive(Debug, PartialEq)]
struct Kept {
    rows: usize,
    limit: usize,
    /// Without rows from a Query Store that is off, the answer is the setting that is off.
    complete: std::result::Result<bool, Option<SourceRefusal>>,
}

async fn after_a_compile_wait(edition: i64, recorded: usize, state: &str, max_snapshot_rows: u32) -> Kept {
    read(edition, Asked::AfterACompileWait, recorded, state, max_snapshot_rows).await
}

/// Query Store has so many queries, and reports this state after the read.
async fn read(edition: i64, asked: Asked, recorded: usize, state: &str, max_snapshot_rows: u32) -> Kept {
    let mut answers = vec![Ok(one("edition", Val::Int(edition)))];
    answers.extend(authority(edition, BEFORE));
    // An export from Azure SQL Database belongs to the database and not to one server, so no proof of a server says when it was.
    let of_the_database = edition == AZURE && matches!(asked, Asked::Export);
    answers.extend(of_the_database.then(|| Ok(clock(BEFORE))));
    answers.extend([Ok(calm(edition)), Ok(calm(edition)), Ok(one("actual_state_desc", Val::Text(state.into())))]);
    answers.extend(authority(edition, AFTER));
    answers.extend(of_the_database.then(|| Ok(clock(AFTER))));
    let mut io = FakeRead::new(answers);
    let budget = CollectionBudget { max_snapshot_rows, ..CollectionBudget::default() };
    let focus = match asked {
        Asked::Export => None,
        Asked::Query => Some(focus(edition, Some("1")).await),
        Asked::AfterACompileWait => Some(focus(edition, None).await),
    };
    let read = LogicalRead::QueryCompilation;
    let mut capture = LogicalCapture::new(read, &budget, focus, HOST.into(), PORT, SnapshotPurpose::Dataset);
    capture.describe(&mut io).await.unwrap();
    let query = capture.begin(&mut io).await.unwrap().unwrap();
    let most = match asked {
        Asked::Query => None,
        Asked::AfterACompileWait => Some("TOP (21) "),
        Asked::Export => Some("TOP (257) "),
    };
    assert!(most.is_none_or(|most| query.parameters.is_empty() && query.sql.contains(most)), "{}", query.sql);

    let sent = (0..recorded.min(query.row_limit))
        .map(|id| replace(&compilation_row(), &[("query_id", Val::Int(id as i64 + 1))]))
        .collect::<Vec<_>>();
    let rows = sent.chunks(8).map(|batch| capture.decode(batch).unwrap().len()).sum();
    let complete = match capture.recheck(&mut io).await {
        Err(error) => Err(Some(error.diagnostic().and_then(|cause| cause.refusal.clone()).expect("a setting"))),
        Ok(recheck) => match recheck.scopes.as_slice() {
            [scope @ SnapshotScope::Available { failure: None, part, .. }] if recheck.unchanged => {
                let why = match state {
                    "READ_WRITE" => SourcePart::FirstRows { of: None },
                    _ => SourcePart::Because(WhyPartial::NotRecording),
                };
                assert_eq!(part.as_ref(), (!scope.is_whole()).then_some(&why));
                Ok(scope.is_whole())
            }
            [SnapshotScope::Unavailable { failure, .. }] if failure.code() == ErrorCode::Unsupported => Err(None),
            _ => panic!("one source"),
        },
    };
    Kept { rows, limit: query.row_limit, complete }
}

/// On a server of its own as on Azure SQL Database.
#[tokio::test]
async fn a_busy_query_store_answers_with_the_first_twenty_queries() {
    for edition in [ENTERPRISE, AZURE] {
        for (recorded, rows, complete) in [(3, 3, true), (20, 20, true), (21, 20, false), (257, 20, false)] {
            let kept = after_a_compile_wait(edition, recorded, "READ_WRITE", 256).await;
            assert_eq!((kept.rows, kept.limit, kept.complete), (rows, 21, Ok(complete)), "{edition} {recorded}");
        }
    }
}

/// Only Azure SQL Database has these components. Other servers aren't asked for them.
#[tokio::test]
async fn a_server_of_its_own_has_no_log_components() {
    let read = LogicalRead::HyperscaleLogComponents;
    let budget = CollectionBudget::default();
    let mut capture = LogicalCapture::new(read, &budget, None, HOST.into(), PORT, SnapshotPurpose::Dataset);
    let mut io = FakeRead::new(vec![Ok(one("edition", Val::Int(ENTERPRISE)))]);
    let error = capture.describe(&mut io).await.err().unwrap();
    assert!(error.diagnostic().is_some_and(|diagnostic| diagnostic.is_not_offered()), "{error:?}");
    assert_eq!(io.queries(), 1);
}

/// Databases in a pool share their server, so a right on one of them doesn't show when that server started. The components
/// are there without that.
#[tokio::test]
async fn a_database_in_a_pool_keeps_its_log_components_and_names_the_right_that_shows_their_server() {
    use crate::resources::hyperscale_log_components::fixture::{layout_row, native_row};
    let read = |started: bool| async move {
        let database = |at: &str| -> Vec<NativeRow> {
            let hyperscale = [
                ("database_edition", Val::Text("Hyperscale".into())),
                ("replica_id", Val::Text("00000001-2222-3333-4444-555555555555".into())),
                ("observed_at", Val::Text(at.into())),
            ];
            let row = replace(&database_context::fixture::row(AZURE), &hyperscale);
            vec![replace(&row, &database_context::fixture::epoch_fields(started))]
        };
        let mut io = FakeRead::new(vec![
            Ok(one("edition", Val::Int(AZURE))),
            Ok(database(BEFORE)),
            Ok(calm(AZURE)),
            Ok(vec![layout_row()]),
            Ok(calm(AZURE)),
            Ok(vec![layout_row()]),
            Ok(database(AFTER)),
        ]);
        let (read, budget) = (LogicalRead::HyperscaleLogComponents, CollectionBudget::default());
        let mut capture = LogicalCapture::new(read, &budget, None, HOST.into(), PORT, SnapshotPurpose::Dataset);
        capture.describe(&mut io).await.unwrap();
        capture.begin(&mut io).await.unwrap().unwrap();
        assert_eq!(capture.decode(&[native_row()]).unwrap().len(), 1);
        let scope = capture.recheck(&mut io).await.unwrap().scopes.pop().unwrap();
        let whole = scope.is_whole();
        let SnapshotScope::Available { failure: None, unplaced, .. } = scope else { panic!("one source") };
        (whole, unplaced.map(|answer| *answer))
    };
    assert_eq!(read(true).await, (true, None));
    let missing = UnplacedAnswer::new("sqlserver_start_time", Some("Hyperscale")).needs("##MS_ServerStateReader##");
    assert_eq!(read(false).await, (false, Some(missing)));
}

/// The question is about a report of another moment, and the server hides whether it was restarted since then. Its answer is
/// only kept as a whole if the connection was there before that report.
#[tokio::test]
async fn an_answer_about_the_log_components_counts_only_if_the_server_was_already_running_at_the_report() {
    use crate::resources::hyperscale_log_components::fixture::{layout_row, native_row};
    let answer = |login: &'static str| async move {
        let database = |at: &str| vec![database_context::fixture::row_without_a_start(at, login)];
        let platform = || Ok(vec![crate::local_source::fixture::azure_platform()]);
        let reported =
            Context::read(&mut FakeRead::new(vec![platform(), Ok(database(BEFORE))]), HOST, PORT).await.unwrap();
        let owner = LocalResourceReadScope::for_question(SameAs::Run, &reported.completed(&reported).unwrap()).unwrap();
        let mut io = FakeRead::new(vec![
            Ok(one("edition", Val::Int(AZURE))),
            Ok(database(BEFORE)),
            Ok(calm(AZURE)),
            Ok(vec![layout_row()]),
            Ok(calm(AZURE)),
            Ok(vec![layout_row()]),
            Ok(database(AFTER)),
        ]);
        let (read, budget) = (LogicalRead::HyperscaleLogComponents, CollectionBudget::default());
        let focus = Some(LogicalFocus { owner, query: None });
        let mut capture = LogicalCapture::new(read, &budget, focus, HOST.into(), PORT, SnapshotPurpose::Dataset);
        capture.describe(&mut io).await.unwrap();
        capture.begin(&mut io).await.unwrap().unwrap();
        assert_eq!(capture.decode(&[native_row()]).unwrap().len(), 1);
        capture.recheck(&mut io).await
    };
    let scope = answer("2020-01-01T08:00:59").await.unwrap().scopes.pop().unwrap();
    assert!(scope.is_whole(), "every row of the run that the question is about");
    assert!(matches!(scope, SnapshotScope::Available { unplaced: None, hidden_start: Some(_), .. }));
    let dropped = answer("2020-01-01T08:01:00.5").await.err().unwrap();
    let why = dropped.diagnostic().and_then(|said| said.refusal.clone()).unwrap();
    assert_eq!(why.labels(), ("unproven-run", "##MS_ServerStateReader##".to_owned()));
}

/// A login without the right has only its own requests in an answer. It can also get the right, or lose it, while the
/// answer comes in.
#[tokio::test]
async fn an_answer_is_only_about_everybody_if_the_login_had_the_right_from_its_start_to_its_end() {
    for sees_everybody in [[true, true], [false, true], [true, false], [false, false]] {
        let server = |at: &str, sees: bool| {
            let mut said = authority(ENTERPRISE, at);
            let database = said.pop().unwrap().ok().unwrap();
            said.push(Ok(vec![replace(&database[0], &[("database_wide", Val::Int(sees.into()))])]));
            said
        };
        let mut answers = vec![Ok(one("edition", Val::Int(ENTERPRISE)))];
        answers.extend(server(BEFORE, sees_everybody[0]));
        answers.extend([Ok(calm(ENTERPRISE)), Ok(calm(ENTERPRISE))]);
        answers.push(Ok(one("actual_state_desc", Val::Text("READ_WRITE".into()))));
        answers.extend(server(AFTER, sees_everybody[1]));
        let mut io = FakeRead::new(answers);
        let (read, budget) = (LogicalRead::QueryCompilation, CollectionBudget::default());
        let mut capture = LogicalCapture::new(read, &budget, None, HOST.into(), PORT, SnapshotPurpose::Dataset);
        capture.describe(&mut io).await.unwrap();
        capture.begin(&mut io).await.unwrap().unwrap();
        capture.decode(&[compilation_row()]).unwrap();
        let scope = capture.recheck(&mut io).await.unwrap().scopes.pop().unwrap();
        let SnapshotScope::Available { failure, .. } = scope else { panic!("the rows were read") };
        let lacks_a_right = failure.map(|failure| failure.code() == ErrorCode::PermissionDenied);
        assert_eq!(lacks_a_right, (sees_everybody != [true, true]).then_some(true), "{sees_everybody:?}");
    }
}

/// Without the start of the server, nobody knows which run of it an answer is from. The right is what's missing.
#[tokio::test]
async fn an_answer_without_the_right_to_see_the_server_names_the_right_and_no_changed_server() {
    let refused = crate::session::ReadError::Source(Error::database(
        ErrorCode::PermissionDenied,
        culprit_model::error::DatabaseFailure::Permission,
        None,
    ));
    let database = replace(&database_context::fixture::row(ENTERPRISE), &[("observed_at", Val::Text(BEFORE.into()))]);
    let mut io = FakeRead::new(vec![
        Ok(one("edition", Val::Int(ENTERPRISE))),
        Ok(vec![replace(&metadata(), &[("observed_at", Val::Text(BEFORE.into()))])]),
        Err(refused),
        Ok(vec![database]),
    ]);
    let focus = Some(focus(ENTERPRISE, None).await);
    let (read, budget) = (LogicalRead::QueryCompilation, CollectionBudget::default());
    let mut capture = LogicalCapture::new(read, &budget, focus, HOST.into(), PORT, SnapshotPurpose::Dataset);
    assert_eq!(capture.describe(&mut io).await.err().unwrap().code, ErrorCode::PermissionDenied);
}

#[tokio::test]
async fn a_smaller_budget_keeps_fewer_queries_and_says_that_there_are_more() {
    for (recorded, rows, complete) in [(5, 5, true), (6, 5, false)] {
        let kept = after_a_compile_wait(AZURE, recorded, "READ_WRITE", 5).await;
        assert_eq!((kept.rows, kept.complete), (rows, Ok(complete)), "{recorded}");
    }
}

/// With 22,000 queries in Query Store, an export used to end without an answer.
#[tokio::test]
async fn an_export_keeps_the_first_queries_and_says_that_there_are_more() {
    for edition in [ENTERPRISE, AZURE] {
        for (recorded, max_rows, rows, complete) in [
            (3, 256, 3, true),
            (256, 256, 256, true),
            (257, 256, 256, false),
            (22_000, 256, 256, false),
            (6, 5, 5, false),
        ] {
            let kept = read(edition, Asked::Export, recorded, "READ_WRITE", max_rows).await;
            assert_eq!(kept, Kept { rows, limit: 257, complete: Ok(complete) }, "{edition} {recorded}");
        }
    }
}

/// SQL Server reports no error for a Query Store that is off. It only has no rows.
#[tokio::test]
async fn no_rows_are_an_answer_only_while_query_store_records() {
    let off = |setting| Err(Some(SourceRefusal::switched_off(setting)));
    for asked in [Asked::Query, Asked::AfterACompileWait, Asked::Export] {
        for (state, complete) in [
            ("READ_WRITE", Ok(true)),
            ("READ_CAPTURE_SECONDARY", Ok(true)),
            ("READ_ONLY", off("QUERY_STORE (OPERATION_MODE = READ_WRITE)")),
            ("OFF", off("QUERY_STORE")),
            ("ERROR", Err(None)),
        ] {
            assert_eq!(read(AZURE, asked, 0, state, 256).await.complete, complete, "{state}");
        }
    }
}

#[tokio::test]
async fn queries_from_before_query_store_stopped_are_kept_as_a_part() {
    for asked in [Asked::Query, Asked::AfterACompileWait, Asked::Export] {
        let kept = read(AZURE, asked, 1, "READ_ONLY", 256).await;
        assert_eq!((kept.rows, kept.complete), (1, Ok(false)));
    }
}

/// After a restore, Query Store can have another query under the same ID.
#[tokio::test]
async fn a_failed_run_from_before_a_restore_isnt_looked_up() {
    let budget = CollectionBudget::default();
    let before = QueryIdGeneration::Known { id: "before the restore".into() };
    for state in [before, QueryIdGeneration::InTarget, QueryIdGeneration::Unknown { refusal: None }] {
        let mut focus = focus(ENTERPRISE, Some("1")).await;
        focus.query.as_mut().unwrap().query_ids = state;
        let mut answers = vec![Ok(one("edition", Val::Int(ENTERPRISE)))];
        answers.extend(authority(ENTERPRISE, BEFORE));
        let mut io = FakeRead::new(answers);
        let read = LogicalRead::QueryCompilation;
        let mut capture = LogicalCapture::new(read, &budget, Some(focus), HOST.into(), PORT, SnapshotPurpose::Dataset);
        let error = capture.describe(&mut io).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert!(io.calls.iter().all(|call| !call.sql.contains("query_store_query")));
    }
}

/// So nobody takes the text of another query for this one.
#[tokio::test]
async fn each_compile_counter_says_which_state_of_the_database_its_query_is_from() {
    let saved = async |edition, asked: Asked, fork: &str| {
        let mut database = authority(edition, BEFORE);
        let Some(Ok(rows)) = database.last_mut() else { panic!("the database comes last") };
        if edition != AZURE {
            rows[0] = replace(&rows[0], &[("recovery_fork_guid", Val::Text(fork.into()))]);
        }
        let mut answers = vec![Ok(one("edition", Val::Int(edition)))];
        answers.extend(database);
        answers.extend((edition == AZURE && matches!(asked, Asked::Export)).then(|| Ok(clock(BEFORE))));
        answers.push(Ok(calm(edition)));
        let mut io = FakeRead::new(answers);
        let focus = match asked {
            Asked::Export => None,
            Asked::Query => Some(focus(edition, Some("1")).await),
            Asked::AfterACompileWait => Some(focus(edition, None).await),
        };
        let (read, budget) = (LogicalRead::QueryCompilation, CollectionBudget::default());
        let mut capture = LogicalCapture::new(read, &budget, focus, HOST.into(), PORT, SnapshotPurpose::Dataset);
        capture.describe(&mut io).await.unwrap();
        let row = replace(&compilation_row(), &[("query_id", Val::Int(1))]);
        let Some(LogicalRow::Compilation(row)) = capture.decode(&[row]).unwrap().pop() else { panic!("one query") };
        assert!(row.is_valid());
        row.query_ids
    };
    let now = "native-recovery-fork";
    let of_the_server = saved(ENTERPRISE, Asked::Export, now).await;
    assert!(matches!(of_the_server, QueryIdGeneration::Known { .. }), "{of_the_server:?}");
    assert_ne!(saved(ENTERPRISE, Asked::Export, "another-after-a-restore").await, of_the_server);
    for asked in [Asked::Query, Asked::AfterACompileWait] {
        assert_eq!(saved(ENTERPRISE, asked, now).await, of_the_server);
    }
    for asked in [Asked::Export, Asked::Query, Asked::AfterACompileWait] {
        assert_eq!(saved(AZURE, asked, now).await, QueryIdGeneration::InTarget);
    }
}

/// The files of a database that is older than SQL Server 2005 have no GUID. So nobody can say which run of its server
/// answered. The counters are kept as a part, and the report takes them.
#[tokio::test]
async fn an_export_of_a_very_old_database_is_kept_without_the_run_of_its_server() {
    let old = |at| {
        let mut answers = authority(ENTERPRISE, at);
        let Some(Ok(rows)) = answers.last_mut() else { panic!("the database comes last") };
        rows[0] = replace(&rows[0], &[("database_file_guid", Val::Null)]);
        answers
    };
    let mut answers = vec![Ok(one("edition", Val::Int(ENTERPRISE)))];
    answers.extend(old(BEFORE));
    answers.extend([Ok(calm(ENTERPRISE)), Ok(calm(ENTERPRISE))]);
    answers.push(Ok(one("actual_state_desc", Val::Text("READ_WRITE".into()))));
    answers.extend(old(AFTER));
    let mut io = FakeRead::new(answers);
    let (read, budget) = (LogicalRead::QueryCompilation, CollectionBudget::default());
    let mut capture = LogicalCapture::new(read, &budget, None, HOST.into(), PORT, SnapshotPurpose::Dataset);
    let header = capture.describe(&mut io).await.unwrap();
    capture.begin(&mut io).await.unwrap().unwrap();
    let Some(LogicalRow::Compilation(row)) = capture.decode(&[compilation_row()]).unwrap().pop() else {
        panic!("a query")
    };
    let after = capture.recheck(&mut io).await.unwrap();
    let why = Some(SourcePart::Because(WhyPartial::UnknownServer));
    assert!(matches!(after.scopes.as_slice(), [SnapshotScope::Available { part, failure: None, .. }] if *part == why));

    let partition = header.partition;
    assert!(matches!(&partition, SourcePartition::InstanceLocal { member: Some(_), epoch: None }), "{partition:?}");
    let (observed_from, observed_until) = (header.observed_from, after.observed_until);
    let database_writable = Some(true);
    let context =
        NativeReadContext { target: header.target, partition, observed_from, observed_until, database_writable };
    assert!(compilation_context_is_valid(&context));
    assert!(compilation_owner(&context, &row.query_ids).is_some());
}

#[tokio::test]
async fn a_number_that_can_not_be_right_costs_at_most_its_own_query() {
    let mut answers = vec![Ok(one("edition", Val::Int(ENTERPRISE)))];
    answers.extend(authority(ENTERPRISE, BEFORE));
    answers.extend([Ok(calm(ENTERPRISE)), Ok(calm(ENTERPRISE))]);
    answers.push(Ok(one("actual_state_desc", Val::Text("READ_WRITE".into()))));
    answers.extend(authority(ENTERPRISE, AFTER));
    let mut io = FakeRead::new(answers);
    let (budget, focus) = (CollectionBudget::default(), Some(focus(ENTERPRISE, None).await));
    let read = LogicalRead::QueryCompilation;
    let mut capture = LogicalCapture::new(read, &budget, focus, HOST.into(), PORT, SnapshotPurpose::Dataset);
    capture.describe(&mut io).await.unwrap();
    capture.begin(&mut io).await.unwrap().unwrap();

    let query =
        |id, changes: &[(&str, Val)]| replace(&replace(&compilation_row(), &[("query_id", Val::Int(id))]), changes);
    let sent = [
        query(1, &[("last_bind_cpu_time", Val::Int(-1)), ("avg_compile_memory_kb", Val::Float(-1.0))]),
        query(2, &[("avg_compile_duration", Val::Float(-1.0))]),
        query(3, &[("count_compiles", Val::Int(-1))]),
        query(4, &[]),
    ];
    let kept = capture.decode(&sent).unwrap();
    let ids = kept.iter().map(|row| {
        let LogicalRow::Compilation(row) = row else { panic!() };
        (row.identity.query_id.as_str(), row.timings.binding.last_cpu_us.is_some())
    });
    assert_eq!(ids.collect::<Vec<_>>(), [("1", false), ("4", true)]);
    let scopes = capture.recheck(&mut io).await.unwrap().scopes;
    let [SnapshotScope::Available { unread_counts, .. }] = scopes.as_slice() else { panic!() };
    let left_out = |column| culprit_model::coverage::UnreadCount { rows_left_out: true, ..lacks(column, 1) };
    let expected = [
        lacks("avg_compile_memory_kb", 1),
        lacks("last_bind_cpu_time", 1),
        left_out("avg_compile_duration"),
        left_out("count_compiles"),
    ];
    assert_eq!(unread_counts.len(), expected.len());
    assert!(expected.iter().all(|gap| unread_counts.contains(gap)), "{unread_counts:?}");
}
