//! Pure driver tests for the catalog stream: SQL construction, physical decoding, database scope, errors, cancel and close.
use super::*;
use crate::resources::test_support::refusal;
use crate::telemetry::streamed::catalog_script::Catalog;
use culprit_model::{
    ErrorCode, GrammarProfile,
    coverage::{ListedTables, SourcePart},
};
use culprit_mssql_knowledge::catalog::reads::capture::{CatalogRecipe, ObjectsOf, fixture::known_objects};
use culprit_mssql_knowledge::catalog::reads::{
    capture::CatalogCapture as CatalogDeclaration, columns::Columns, index_operations::IndexOperations, tables::Tables,
};
use culprit_mssql_knowledge::catalog::sql::CatalogWindow;
use culprit_mssql_knowledge::catalog::tables::MssqlTableSnapshot;
use culprit_mssql_knowledge::reads::{DatasetRead, DeclaredRead, ReadRow};
use culprit_mssql_knowledge::row::RowError;
use culprit_mssql_knowledge::session::{Opening, SqlServerSession, StreamQuery};
use culprit_protocol::SnapshotRecheck;
use culprit_read::NativePagedCapture;

const FROM: &str = "2020-01-01T06:02:00Z";
const UNTIL: &str = "2020-01-01T06:02:01Z";

fn local_authority(edition: i64, at: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(edition),
        &[
            ("database_name", Val::Text("fixture".into())),
            ("catalog_database_name", Val::Text("fixture".into())),
            ("incarnation", Val::Null),
            ("physical_incarnation", Val::Null),
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("observed_at", Val::Text(at.into())),
            ("major", Val::Int(if matches!(edition, 5 | 8) { 12 } else { 16 })),
            ("updateability", Val::Text("READ_WRITE".into())),
        ],
    )
}

fn local_owner(edition: i64, row: Rec) -> Vec<ReadResult<Vec<Rec>>> {
    let major = crate::read::integer(&row, "major").unwrap().to_string();
    vec![
        Ok(vec![replace(
            &crate::instance::test_support::metadata(),
            &[("edition", Val::Int(edition)), ("major", Val::Text(major))],
        )]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![row]),
    ]
}

fn local_replies(catalog: DeclaredRead, edition: i64) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = vec![Ok(vec![Rec::of(&[("edition", Val::Int(edition))])])];
    replies.extend(local_owner(edition, local_authority(edition, FROM)));
    replies.push(Ok(vec![clock(FROM)]));
    replies.push(Ok(vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()]));
    replies.extend(catalog.layout().into_iter().map(Ok));
    replies.extend(
        (0..catalog.statements())
            .map(|_| Ok(vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()])),
    );
    replies.extend(local_owner(edition, local_authority(edition, UNTIL)));
    replies.push(Ok(vec![clock(UNTIL)]));
    replies
}

fn azure_replies(catalog: DeclaredRead) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity()]),
        Ok(vec![clock(FROM)]),
        Ok(vec![pressure()]),
    ];
    replies.extend(catalog.layout().into_iter().map(Ok));
    replies.extend((0..catalog.statements()).map(|_| Ok(vec![pressure()])));
    replies.extend([Ok(vec![identity()]), Ok(vec![clock(UNTIL)])]);
    replies
}

fn capture<D: CatalogRecipe>(source: &'static str, budget: CollectionBudget) -> CatalogDeclaration<D> {
    let opening = Opening {
        subject: culprit_protocol::CollectionSubject::Database,
        budget: crate::capture_budgets::bounded("mssql.tables", &budget),
        host: "fixture.invalid".into(),
        port: 1433,
        approval: None,
        kept_failures: Default::default(),
    };
    CatalogDeclaration::new(source, opening)
}

fn reader<D: CatalogRecipe>(
    source: &'static str,
    native: FakeRead,
    batches: Vec<ReadResult<ReadBatch>>,
    pause_batches: bool,
    budget: CollectionBudget,
) -> StreamReader<StreamingRead, CatalogDeclaration<D>> {
    let io = StreamingRead { native, batches: batches.into(), starts: 0, pause_batches };
    StreamReader::bind(io, capture(source, budget))
}

/// The answers of a list that has these rows. It first asks which objects there are.
fn listed(rows: Vec<ReadResult<ReadBatch>>) -> Vec<ReadResult<ReadBatch>> {
    let objects = known_objects(rows.iter().flatten().flat_map(|batch| &batch.rows));
    std::iter::once(Ok(ReadBatch { rows: objects, complete: true })).chain(rows).collect()
}

#[tokio::test]
async fn catalog_profiles_bind_the_observed_primary_and_stop_before_work_if_retired() {
    use culprit_mssql_knowledge::catalog::reads::statistics::Statistics;
    use std::sync::atomic::{AtomicBool, Ordering};
    for retire in [false, true] {
        let mut database = culprit_model::DatabaseIdentity::server(
            culprit_mssql_knowledge::ID,
            "sample",
            "fixture.invalid",
            1433,
            None,
        );
        database.incarnation = Some("logical-guid".into());
        let active = Arc::new(AtomicBool::new(true));
        let live = active.clone();
        let approval = crate::telemetry::scripted_profile::builtin(
            database.into(),
            culprit_protocol::SourcePartition::Target,
            Some(true),
            move || live.load(Ordering::Acquire),
        );
        let io = StreamingRead {
            native: FakeRead::new(azure_replies(DeclaredRead::Statistics))
                .with_generation(1)
                .with_binding(approval.guard().clone()),
            batches: listed(vec![batch(culprit_mssql_knowledge::catalog::reads::statistics::fixture::row(), true)])
                .into(),
            starts: 0,
            pause_batches: false,
        };
        let statistics = capture::<Statistics>(Statistics::SAVED.source, CollectionBudget::default());
        let mut reader = StreamReader::bind(io, statistics);
        let header = reader.describe().await.unwrap();
        assert_eq!(approval.guard().checked_binding().unwrap().target, header.target);
        if retire {
            let count = reader.query_count();
            active.store(false, Ordering::Release);
            assert!(reader.begin().await.is_err());
            assert_eq!(reader.query_count(), count);
            assert_eq!(reader.io.starts, 0);
        } else {
            reader.begin().await.unwrap();
            assert!(reader.next_batch().await.unwrap().complete);
            let query = &reader.io.native.calls.last().unwrap().sql;
            let (stage, properties) = query.split_once("OUTER APPLY sys.dm_db_stats_properties").unwrap();
            assert!(stage.contains("TOP (@P1)") && stage.contains("JOIN sys.stats st ON st.object_id=t.object_id"));
            assert!(properties.starts_with("(st.object_id,st.stats_id) sp"), "the properties of the same row");
            assert!(reader.recheck().await.unwrap().unchanged);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn catalog_reader_constructs_bounded_sql_and_decodes_physical_rows_for_columns_and_index_operations() {
    let budget = CollectionBudget { max_sql_bytes: 1024, max_snapshot_rows: 17, ..Default::default() };
    let row = replace(
        &culprit_mssql_knowledge::catalog::reads::columns::fixture::row(),
        &[("default_bytes", Val::Int(2048)), ("default_value", Val::Null)],
    );
    let batches = listed(vec![batch(row, true)]);
    let mut columns = reader::<Columns>(
        Columns::SAVED.source,
        FakeRead::new(azure_replies(DeclaredRead::Columns)),
        batches,
        false,
        budget,
    );
    columns.describe().await.unwrap();
    columns.begin().await.unwrap();
    let attempts = columns.query_count();
    assert!(columns.recheck().await.is_err());
    assert_eq!(columns.query_count(), attempts, "the original stream has to drain before the scope check");
    let page = columns.next_batch().await.unwrap();
    assert!(page.complete);
    let data_query = columns.io.native.calls.last().unwrap();
    assert!(data_query.sql.contains("DATALENGTH(dc.definition)<=1024"));
    assert_eq!(data_query.parameters, [18, i32::MIN.into(), i32::MAX.into()].map(Parameter::Integer));
    assert_eq!(data_query.limit, 18);
    let [column] = page.rows.as_slice() else { panic!("decoded column row") };
    assert!(matches!(
        column.default.as_ref().unwrap().payload,
        culprit_model::plan::DefinitionPayload::Unavailable {
            reason: culprit_model::plan::PayloadUnavailable::Oversized
        }
    ));
    assert!(columns.recheck().await.unwrap().unchanged);
    assert_eq!(columns.io.starts, 2);
    assert_eq!(columns.close().await, SourceShutdown::Quiescent);
    assert_eq!(columns.io.native.closed, 1);

    let mut ops = reader::<IndexOperations>(
        IndexOperations::SAVED.source,
        FakeRead::new(azure_replies(DeclaredRead::IndexOperations)),
        vec![batch(culprit_mssql_knowledge::catalog::reads::index_operations::fixture::row(), true)],
        false,
        CollectionBudget::default(),
    );
    ops.describe().await.unwrap();
    ops.begin().await.unwrap();
    let page = ops.next_batch().await.unwrap();
    assert!(page.complete);
    let [fact] = page.rows.as_slice() else { panic!("decoded index operations") };
    assert!(fact.is_valid());
    assert!(ops.recheck().await.unwrap().unchanged);
    assert_eq!(ops.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn each_part_of_a_catalog_is_sent_only_after_fresh_admission() {
    for busy in [false, true] {
        let mut replies = azure_replies(DeclaredRead::Columns);
        let load = if busy { 99.0 } else { 5.0 };
        // Before the question which tables there are, before each of two parts, and before the same question at the end.
        replies.insert(6, Ok(vec![replace(&pressure(), &[("avg_instance_cpu_percent", Val::Float(load))])]));
        replies.insert(7, Ok(vec![pressure()]));
        let columns = |tables: std::ops::RangeInclusive<i64>| -> Vec<Rec> {
            let row = culprit_mssql_knowledge::catalog::reads::columns::fixture::row();
            tables.map(|table| replace(&row, &[("object_id", Val::Int(table))])).collect()
        };
        let objects = known_objects(&columns(1..=52));
        let batches = vec![
            Ok(ReadBatch { rows: objects.clone(), complete: true }),
            Ok(ReadBatch { rows: columns(1..=23), complete: false }),
            Ok(ReadBatch { rows: columns(24..=50), complete: true }),
            Ok(ReadBatch { rows: columns(51..=52), complete: true }),
            Ok(ReadBatch { rows: objects, complete: true }),
        ];
        let budget = CollectionBudget { max_snapshot_rows: 60, ..Default::default() };
        let mut source = reader::<Columns>(Columns::SAVED.source, FakeRead::new(replies), batches, false, budget);
        source.describe().await.unwrap();
        source.begin().await.unwrap();
        assert_eq!(source.next_batch().await.unwrap().rows.len(), 23, "the numbers aren't handed over");
        assert!(!source.next_batch().await.unwrap().complete);
        assert_eq!(source.io.starts, 2);
        assert!(source.recheck().await.is_err());
        if busy {
            assert!(source.next_batch().await.is_err());
            assert_eq!(source.io.starts, 2);
            assert!(source.next_batch().await.is_err());
        } else {
            let part = source.next_batch().await.unwrap();
            assert_eq!((part.rows.len(), part.complete), (2, false));
            let call = source.io.native.calls.last().unwrap();
            assert_eq!(call.limit, 61);
            assert_eq!(call.parameters, [61, 51, 52].map(Parameter::Integer));
            let end = source.next_batch().await.unwrap();
            assert!(end.complete && end.rows.is_empty());
            assert_eq!(source.io.starts, 4);
            assert!(source.recheck().await.unwrap().unchanged);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

fn table(object: i64, rows: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::catalog::reads::tables::fixture::row(),
        &[
            ("object_id", Val::Int(object)),
            ("full_text_object_id", Val::Int(object)),
            ("row_count", Val::Text(rows.into())),
        ],
    )
}

#[tokio::test]
async fn a_paged_table_list_keeps_its_tables_past_a_negative_row_count_and_counts_them_across_batches() {
    let batches = vec![
        Ok(ReadBatch { rows: vec![table(100, "5"), table(101, "-5")], complete: false }),
        Ok(ReadBatch { rows: vec![table(102, "-6")], complete: true }),
    ];
    let native = FakeRead::new(azure_replies(DeclaredRead::Tables));
    let batches = listed(batches);
    let mut source = reader::<Tables>(Tables::SAVED.source, native, batches, false, CollectionBudget::default());
    source.describe().await.unwrap();
    source.begin().await.unwrap();
    let mut counts = Vec::new();
    for _ in 0..2 {
        for row in source.next_batch().await.unwrap().rows {
            counts.push(row.estimated_rows.map(culprit_model::Counter::get));
        }
    }
    assert_eq!(counts, [Some(5), None, None]);
    let recheck = source.recheck().await.unwrap();
    let [scope @ culprit_protocol::SnapshotScope::Available { unread_counts, .. }] = recheck.scopes.as_slice() else {
        panic!("one readable source")
    };
    assert!(scope.is_whole());
    let [unread] = unread_counts.as_slice() else { panic!("one column") };
    assert_eq!((unread.column.as_str(), unread.rows, unread.rows_left_out), ("row_count", 2, false));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

/// A database in an elastic pool shows its load and its sizes to a login with rights on it, but not how often it used an
/// index.
#[tokio::test]
async fn a_login_without_the_role_on_the_server_gets_every_index_with_its_size_and_the_name_of_the_role() {
    use culprit_model::error::{DeclaredRight, SourceRefusal};
    use culprit_mssql_knowledge::catalog::{indexes::MssqlIndexUsage, reads::indexes::Indexes};
    for refuses in [false, true] {
        let mut replies = azure_replies(DeclaredRead::Indexes);
        if refuses {
            // The question about the use of the indexes is the last one before the rows.
            replies[3 + DeclaredRead::Indexes.layout().len()] = Err(refusal(ErrorCode::PermissionDenied, 300));
        }
        let row = DeclaredRead::Indexes.row();
        let batches = listed(vec![batch(row, true)]);
        let mut source = reader::<Indexes>(
            Indexes::SAVED.source,
            FakeRead::new(replies),
            batches,
            false,
            CollectionBudget::default(),
        );
        source.describe().await.unwrap();
        source.begin().await.unwrap();
        let mut indexes = Vec::new();
        loop {
            let batch = source.next_batch().await.unwrap();
            indexes.extend(batch.rows);
            if batch.complete {
                break;
            }
        }
        let [index] = &indexes[..] else { panic!("{}", indexes.len()) };
        assert!(index.reserved_bytes.is_some());
        assert_eq!(index.usage == MssqlIndexUsage::NotCollected, refuses);
        let recheck = source.recheck().await.unwrap();
        let [scope @ culprit_protocol::SnapshotScope::Available { unread_use, .. }] = recheck.scopes.as_slice() else {
            panic!("one readable source")
        };
        assert!(scope.is_whole(), "no index is missing");
        let role = SourceRefusal::missing_right(&[DeclaredRight::everywhere("##MS_ServerStateReader##")]);
        assert_eq!(*unread_use, refuses.then(|| Box::new(role)));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_catalog_over_the_row_limit_hands_over_its_rows_and_checks_the_source_again() {
    let page = Ok(ReadBatch { rows: (1..=4).map(|id| table(id, "5")).collect(), complete: true });
    let native = FakeRead::new(azure_replies(DeclaredRead::Tables));
    let budget = CollectionBudget { max_snapshot_rows: 3, ..Default::default() };
    let mut source = reader::<Tables>(Tables::SAVED.source, native, listed(vec![page]), false, budget);
    source.describe().await.unwrap();
    source.begin().await.unwrap();
    let batch = source.next_batch().await.unwrap();
    assert_eq!((batch.rows.len(), batch.complete), (3, true));
    let recheck = source.recheck().await.unwrap();
    let [culprit_protocol::SnapshotScope::Available { failure: None, part: Some(part), .. }] =
        recheck.scopes.as_slice()
    else {
        panic!("a cut source without an error")
    };
    let first = ListedTables::First { read: 3, of: 4, stopped: CollectionStop::RowLimit };
    assert_eq!(*part, SourcePart::Tables(first));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

/// A table list that leaves out a table whose row count can't be read.
struct CountedTables;
#[async_trait::async_trait]
impl CatalogRecipe for CountedTables {
    type Layout = <Tables as CatalogRecipe>::Layout;
    type Row = MssqlTableSnapshot;
    const LIST: Option<ObjectsOf> = Tables::LIST;
    fn layouts(budget: &CollectionBudget) -> Vec<Self::Layout> {
        Tables::layouts(budget)
    }
    async fn layout<R: culprit_mssql_knowledge::session::SqlServerSession>(
        reader: &mut R,
        budget: &CollectionBudget,
    ) -> culprit_model::Result<Self::Layout> {
        <Tables as CatalogRecipe>::layout(reader, budget).await
    }
    fn query(layout: &Self::Layout, window: CatalogWindow) -> String {
        Tables::query(layout, window)
    }
    fn decode(row: &Rec, layout: &Self::Layout, grammar: &GrammarProfile) -> Result<MssqlTableSnapshot, RowError> {
        Tables::decode(row, layout, grammar).map_err(RowError::required)
    }
    fn is_whole(row: &MssqlTableSnapshot) -> bool {
        Tables::is_whole(row)
    }
}

#[tokio::test]
async fn a_part_is_followed_by_the_next_one_even_if_some_or_all_of_its_rows_were_left_out() {
    // The part of 50 tables ends with one that is left out, or has nothing else.
    for first_left_out in [50, 1] {
        let page = |objects: std::ops::RangeInclusive<i64>| {
            objects.map(|id| table(id, if id < first_left_out { "5" } else { "-5" })).collect()
        };
        let mut batches = listed(vec![
            Ok(ReadBatch { rows: page(1..=23), complete: false }),
            Ok(ReadBatch { rows: page(24..=50), complete: true }),
            batch(table(51, "5"), true),
        ]);
        let objects = batches[0].as_ref().unwrap().rows.clone();
        batches.push(Ok(ReadBatch { rows: objects, complete: true }));
        let mut replies = azure_replies(DeclaredRead::Tables);
        replies.splice(5..5, [Ok(vec![pressure()]), Ok(vec![pressure()])]);
        let mut source = reader::<CountedTables>(
            Tables::SAVED.source,
            FakeRead::new(replies),
            batches,
            false,
            CollectionBudget::default(),
        );
        source.describe().await.unwrap();
        source.begin().await.unwrap();
        let mut read = Vec::new();
        loop {
            let batch = source.next_batch().await.unwrap();
            assert!(batch.complete || !batch.rows.is_empty(), "the receiver refuses an empty batch before the end");
            read.extend(batch.rows.iter().map(|table| table.identity.object_id));
            if batch.complete {
                break;
            }
        }
        assert!(read.iter().map(|id| i64::from(*id)).eq((1..first_left_out).chain([51])));
        assert_eq!(source.io.starts, 4);
        let recheck = source.recheck().await.unwrap();
        let [scope @ culprit_protocol::SnapshotScope::Available { unread_counts, .. }] = recheck.scopes.as_slice()
        else {
            panic!("one readable source")
        };
        assert!(scope.is_whole());
        let [unread] = unread_counts.as_slice() else { panic!("one column") };
        assert_eq!((unread.rows, unread.rows_left_out), (51 - first_left_out as u32, true));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

/// Leaves out every row whose number is negative.
struct Numbers;
#[async_trait::async_trait]
impl StreamDeclaration for Numbers {
    type Header = ();
    type Row = i64;
    async fn describe<S: SqlServerSession>(&mut self, _: &mut S) -> Result<()> {
        Ok(())
    }
    async fn begin<S: SqlServerSession>(&self, _: &mut S) -> Result<Option<StreamQuery>> {
        Ok(Some(StreamQuery { sql: String::new(), parameters: vec![], row_limit: 1 }))
    }
    fn decode(&mut self, rows: &[Rec]) -> Result<Vec<i64>> {
        Ok(rows.iter().filter_map(|row| crate::read::integer(row, "number").ok()).collect())
    }
    async fn recheck<S: SqlServerSession>(&self, _: &mut S) -> Result<SnapshotRecheck<std::convert::Infallible>> {
        unreachable!()
    }
}

#[tokio::test]
async fn a_page_whose_rows_are_all_left_out_does_not_end_the_read() {
    let number = |value, complete| batch(Rec::of(&[("number", Val::Int(value))]), complete);
    let io = StreamingRead {
        native: FakeRead::new(vec![]),
        batches: vec![number(-1, false), number(-2, false), number(3, false), number(-4, true)].into(),
        starts: 0,
        pause_batches: false,
    };
    let mut source = StreamReader::bind(io, Numbers);
    source.describe().await.unwrap();
    source.begin().await.unwrap();
    let first = source.next_batch().await.unwrap();
    assert_eq!((first.rows, first.complete), (vec![3], false));
    let last = source.next_batch().await.unwrap();
    assert_eq!((last.rows, last.complete), (vec![], true));
}

#[tokio::test]
async fn catalog_reader_rejects_foreign_database_rows_and_preserves_original_errors_and_shutdown() {
    let foreign =
        replace(&culprit_mssql_knowledge::catalog::reads::tables::fixture::row(), &[("database_id", Val::Int(6))]);
    let mut scoped = reader::<Tables>(
        Tables::SAVED.source,
        FakeRead::new(local_replies(DeclaredRead::Tables, 8)).with_generation(1),
        listed(vec![batch(foreign, true)]),
        false,
        CollectionBudget::default(),
    );
    scoped.describe().await.unwrap();
    scoped.begin().await.unwrap();
    assert_eq!(CollectionStop::from_error(&scoped.next_batch().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(scoped.io.starts, 1);
    assert_eq!(scoped.close().await, SourceShutdown::Quiescent);
    assert_eq!(scoped.io.native.closed, 1);

    for (error, expected_stop, shutdown) in [
        (ReadError::Stopped(CollectionStop::TimedOut), Some(CollectionStop::TimedOut), SourceShutdown::Quiescent),
        (
            ReadError::Stopped(CollectionStop::CancellationUnconfirmed),
            Some(CollectionStop::CancellationUnconfirmed),
            SourceShutdown::Unconfirmed,
        ),
        (refusal(ErrorCode::PermissionDenied, 300), None, SourceShutdown::Quiescent),
    ] {
        let mut native = FakeRead::new(local_replies(DeclaredRead::Tables, 8)).with_generation(1);
        native.shutdown = shutdown;
        let mut failing =
            reader::<Tables>(Tables::SAVED.source, native, vec![Err(error)], false, CollectionBudget::default());
        failing.describe().await.unwrap();
        failing.begin().await.unwrap();
        let err = failing.next_batch().await.err().unwrap();
        match expected_stop {
            Some(stop) => assert_eq!(CollectionStop::from_error(&err), stop),
            None => assert_eq!(err.code, ErrorCode::PermissionDenied),
        }
        assert_eq!(failing.close().await, shutdown);
        assert_eq!(failing.io.native.closed, 1);
    }
}

#[tokio::test]
async fn cancelling_a_paused_catalog_stream_keeps_close_owned_on_the_same_reader() {
    let mut native = FakeRead::new(local_replies(DeclaredRead::Tables, 8)).with_generation(1);
    native.shutdown = SourceShutdown::Unconfirmed;
    let mut paused = reader::<Tables>(Tables::SAVED.source, native, vec![], true, CollectionBudget::default());
    paused.describe().await.unwrap();
    paused.begin().await.unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), paused.next_batch()).await.is_err());
    assert_eq!(paused.io.starts, 1);
    let attempts = paused.query_count();
    assert!(paused.next_batch().await.is_err());
    assert!(paused.recheck().await.is_err());
    assert_eq!(paused.query_count(), attempts, "a retired delivery cannot touch the held stream again");
    assert_eq!(paused.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(paused.io.native.closed, 1);
}

#[tokio::test]
async fn failed_catalog_retry_retires_the_original_layout_and_database_owner() {
    let mut replies = azure_replies(DeclaredRead::Columns);
    replies.truncate(4);
    replies.push(Err(ReadError::Stopped(CollectionStop::TimedOut)));
    let mut source =
        reader::<Columns>(Columns::SAVED.source, FakeRead::new(replies), vec![], false, CollectionBudget::default());
    source.describe().await.unwrap();
    let error = source.describe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    let attempts = source.query_count();
    assert!(source.begin().await.is_err());
    assert!(source.recheck().await.is_err());
    assert_eq!(source.io.starts, 0);
    assert_eq!(source.query_count(), attempts);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
