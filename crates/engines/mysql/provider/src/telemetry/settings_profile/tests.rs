//! Scripted source controls reuse the existing phase-counting native reader, never a second connection.
use super::*;
use crate::rows::Value;
use crate::{
    read::{
        OwnedRead, QueryRead,
        test_support::{Approval, Read},
    },
    rows::Rec,
};
use culprit_protocol::{LocalResourceReadScope, NativeReadContext};
use culprit_read::NativeProfileGuard;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
const FROM: &str = "2020-01-01T06:00:00Z";
const UNTIL: &str = "2020-01-01T06:00:00.200000Z";
struct Stream {
    native: Read,
    profile: NativeProfileGuard,
    active: Arc<AtomicBool>,
    retire_after: Option<usize>,
    batches: VecDeque<Result<ReadBatch<Rec>>>,
    late_failure: bool,
    stream_generation: Option<u64>,
    stream_active: bool,
    stream_transition: Option<Option<u64>>,
    native_batches: usize,
    page_rows: usize,
}
impl QueryRead for Stream {
    fn connection_generation(&self) -> Option<u64> {
        if self.stream_active { None } else { self.native.connection_generation() }
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, limit: usize) -> Result<Vec<Rec>> {
        self.profile.check_connection(self.native.connection_generation())?;
        let rows = self.native.read(sql, parameters, limit).await;
        if self.retire_after == Some(self.native.queries.len()) {
            self.active.store(false, Ordering::Release);
        }
        rows
    }
    async fn explain(&mut self, _: &str) -> Result<Option<Rec>> {
        panic!("Settings never explains application SQL")
    }
    fn queries_left(&self) -> u32 {
        self.native.queries_left()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        self.native.until_innodb_looks_again().await
    }
}
#[async_trait::async_trait]
impl OwnedRead for Stream {
    fn query_count(&self) -> u32 {
        self.native.query_count()
    }
    fn read_metrics(&self) -> Option<culprit_protocol::read_metrics::ClientReadMetrics> {
        self.native.read_metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.native.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}
#[async_trait::async_trait]
impl snapshot_io::SnapshotIo for Stream {
    fn snapshot_generation(&self) -> Option<u64> {
        if self.stream_active {
            self.stream_generation.filter(|generation| Some(*generation) == self.native.connection_generation())
        } else {
            self.connection_generation()
        }
    }
    fn elapsed(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Value>, limit: usize) -> Result<()> {
        let generation = self.connection_generation();
        let rows = self.read(sql, parameters, limit).await?;
        self.stream_generation = generation;
        self.stream_active = true;
        if rows.is_empty() {
            self.batches.push_back(Ok(ReadBatch { rows, complete: !self.late_failure }));
        } else {
            let count = rows.len().div_ceil(self.page_rows);
            let mut rows = rows.into_iter();
            for n in 0..count {
                self.batches.push_back(Ok(ReadBatch {
                    rows: rows.by_ref().take(self.page_rows).collect(),
                    complete: n + 1 == count && !self.late_failure,
                }));
            }
        }
        if self.late_failure {
            self.batches.push_back(Err(CollectionStop::SourceUnavailable.error()));
        }
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Rec>> {
        let mut batch = self.batches.pop_front().expect("declared native page");
        if self.native_batches == 1
            && let Some(generation) = self.stream_transition
        {
            self.native.generation = generation;
            if let Ok(batch) = &mut batch {
                batch.complete = false;
            } // the lost/replaced task has not supplied native EOF
        }
        self.native_batches += 1;
        if batch.as_ref().is_err() || batch.as_ref().is_ok_and(|batch| batch.complete) {
            self.stream_active = false;
            self.stream_generation = None;
        }
        batch
    }
}
fn budget() -> CollectionBudget {
    bounded_budget(&CollectionBudget { page_rows: 1, ..Default::default() })
}
fn context(at: &str, maria: bool, instrumented: bool, writable: bool) -> Result<Vec<Rec>> {
    let row = super::super::activity::tests::context(at, 1)?.remove(0).with_fields(&[
        ("version", if maria { "11.8.9-MariaDB" } else { "8.4.6" }.into()),
        ("performance_schema", u64::from(instrumented).into()),
        ("read_only", u64::from(!writable).into()),
    ]);
    Ok(vec![row])
}
fn epoch(maria: bool) -> Result<Vec<Rec>> {
    Ok(vec![super::super::activity::tests::epoch()?.remove(0).with_fields(&[(
        "native_member",
        if maria { "q83hHHfky00d9QAi5bwmy+JVlfE=" } else { "f54a461c-0001-4000-8000-000000000001" }.into(),
    )])])
}
fn rows() -> Vec<Rec> {
    vec![
        Rec::from_values(vec![("variable_name", "slow_query_log".into()), ("value", "OFF".into())]),
        Rec::from_values(vec![("variable_name", "sort_buffer_size".into()), ("value", Value::Null)]),
    ]
}
fn replies(maria: bool, instrumented: bool, writable: bool) -> Vec<Result<Vec<Rec>>> {
    vec![
        context(FROM, maria, instrumented, writable),
        epoch(maria),
        super::super::activity::tests::grants(),
        Ok(rows()),
        context(UNTIL, maria, instrumented, writable),
        epoch(maria),
    ]
}
async fn reader(
    budget: &CollectionBudget,
    maria: bool,
    instrumented: bool,
    writable: bool,
) -> (MysqlSnapshotReader<Stream>, Arc<AtomicBool>) {
    let original = super::super::activity::tests::connector();
    let mut expected = Read::with(replies(maria, instrumented, writable));
    let expected = metadata::process(&mut expected, original.target(), None).await.unwrap();
    let expected = expected.activity_context(&expected).unwrap();
    assert!(expected.has_qualified_local_owner());
    let active = Arc::new(AtomicBool::new(true));
    let scope = LocalResourceReadScope::from_context(&expected).unwrap();
    let profile = NativeProfileGuard::new(Arc::new(Approval {
        active: active.clone(),
        allows_context: move |context: &NativeReadContext| scope.is_place_of(context),
    }));
    let approved = culprit_mysql_knowledge::reads::capture::profile::Approved::EVERY;
    let admitted = crate::native_profile::NativeProfile::new(profile.clone(), None).approved_for(approved);
    let connector = Arc::new(original.with_profile(admitted));
    (
        MysqlSnapshotReader {
            io: Stream {
                native: Read::with(replies(maria, instrumented, writable))
                    .with_native_phases()
                    .with_query_budget(budget.max_queries, 7),
                profile,
                active: active.clone(),
                retire_after: None,
                late_failure: false,
                stream_generation: None,
                stream_active: false,
                stream_transition: None,
                native_batches: 0,
                batches: VecDeque::new(),
                page_rows: budget.page_rows as usize,
            },
            connector,
            read: PagedRead::new(MysqlSnapshotKind::Settings, budget),
            last: Default::default(),
            began: tokio::time::Instant::now(),
            page_rows: budget.page_rows as usize,
            held: None,
        },
        active,
    )
}
async fn drain(reader: &mut MysqlSnapshotReader<Stream>) -> Result<Vec<SnapshotRecord<MysqlSnapshotRow>>> {
    reader.begin().await?;
    let mut records = vec![];
    loop {
        let batch = reader.next_batch().await?;
        records.extend(batch.rows);
        if batch.complete {
            return Ok(records);
        }
    }
}
#[tokio::test]
async fn settings_uses_fifteen_actual_phases_with_native_member_and_no_instrumentation_dependency_or_repage_sql() {
    for maria in [false, true] {
        for instrumented in [false, true] {
            for writable in [false, true] {
                let budget = budget();
                let (mut reader, _) = reader(&budget, maria, instrumented, writable).await;
                let before = reader.describe().await.unwrap();
                assert_eq!(reader.query_count(), 11);
                assert!(before.database().incarnation.is_none());
                assert_eq!(before.partition(), culprit_protocol::SourcePartition::Target);
                assert!(before.execution().unwrap().has_qualified_local_owner());
                assert!(before.settings().is_some());
                let rows = drain(&mut reader).await.unwrap();
                assert_eq!(reader.query_count(), 12);
                assert_eq!(rows.len(), 2);
                let complete = reader.recheck().await.unwrap();
                assert!(complete.unchanged);
                assert_eq!(reader.query_count(), 15);
                let context = complete.execution.unwrap();
                assert!(context.has_qualified_local_owner());
                assert_eq!(context.database_writable, Some(writable));
                assert!(context.completes_read(before.execution().unwrap()));
                let settings = complete.settings_context.unwrap();
                assert!(settings.flavor == if maria { crate::Flavor::Mariadb } else { crate::Flavor::Mysql });
                let MysqlSnapshotRow::Setting(missing) = &rows[1].record else { panic!("native setting") };
                assert!(missing.clone().into_observation().unwrap().value_in_use.is_none());
                assert!(missing.project().is_none());
                assert_eq!(reader.io.native.queries.len(), 6);
                assert!(
                    reader
                        .io
                        .native
                        .queries
                        .iter()
                        .all(|(sql, _, _)| !sql.contains("events_statements") && !sql.contains("setup_consumers"))
                );
                assert_eq!(reader.close().await, SourceShutdown::Quiescent);
                assert_eq!(reader.io.native.closed, 1);
            }
        }
    }
}
fn table(name: &str) -> Rec {
    Rec::from_values(vec![
        ("name", name.into()),
        ("engine", "InnoDB".into()),
        ("table_type", "BASE TABLE".into()),
        ("row_estimate", 7u64.into()),
        ("data_bytes", 0u64.into()),
        ("index_bytes", 0u64.into()),
        ("has_pk", "1".into()),
    ])
}
/// The tables are those of the whole database, whichever server answered. A cut list is complete for no check, so it says
/// what it lacks.
#[tokio::test]
async fn a_guarded_list_of_tables_names_its_server_and_says_how_many_there_are() {
    use culprit_model::coverage::{ListedTables, SourcePart};
    use culprit_mysql_knowledge::{catalog::Kind, reads::DECLARED};
    let list = DECLARED.iter().find(|read| read.id == "mysql.tables").unwrap();
    let first = ListedTables::First { read: 1, of: 2, stopped: CollectionStop::RowLimit };
    for (max_snapshot_rows, lacks) in [(2, None), (1, Some(SourcePart::Tables(first)))] {
        let budget = list.bounded(&CollectionBudget { page_rows: 1, max_snapshot_rows, ..Default::default() });
        let (mut reader, _) = reader(&budget, false, true, true).await;
        reader.read = PagedRead::new(MysqlSnapshotKind::Catalog(Kind::Tables), &budget);
        let tables = || Ok(vec![table("orders"), table("users")]);
        reader.io.native.replies[3] = tables();
        reader.io.native.replies.insert(3, tables());
        let before = reader.describe().await.unwrap();
        assert_eq!(before.partition(), culprit_protocol::SourcePartition::Target);
        assert!(before.execution().unwrap().has_qualified_local_owner() && before.settings().is_none());
        assert_eq!(drain(&mut reader).await.unwrap().len(), max_snapshot_rows as usize);
        let complete = reader.recheck().await.unwrap();
        assert!(complete.unchanged && complete.settings_context.is_none());
        assert!(complete.execution.unwrap().completes_read(before.execution().unwrap()));
        // The context at both ends, and each statement with a bound value counts twice.
        assert_eq!(reader.query_count(), 14 + 2 * 2);
        let [culprit_protocol::SnapshotScope::Available { part, .. }] = &complete.scopes[..] else {
            panic!("one source")
        };
        assert_eq!(part, &lacks);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
/// The last index is complete only at the end of the list. If each row of the last page is another index, one of them has no
/// room in it any more. The collector refuses a page with too many, and ends the list there.
#[tokio::test]
async fn no_page_of_the_indexes_has_more_of_them_than_it_may() {
    use culprit_mysql_knowledge::{catalog::Kind, reads::DECLARED};
    let index = |name: &str| {
        Rec::from_values(vec![
            ("table_name", "orders".into()),
            ("index_name", name.into()),
            ("non_unique", "0".into()),
            ("seq", "1".into()),
            ("column_name", "id".into()),
            ("collation", "A".into()),
            ("sub_part", Value::Null),
            ("index_type", "BTREE".into()),
            ("visible", "YES".into()),
            ("cardinality", 5u64.into()),
        ])
    };
    // The list of the indexes asks for the tables first, and the one of the statistics for the histograms after it.
    for (id, kind, by_table) in [("mysql.indexes", Kind::Indexes, true), ("mysql.statistics", Kind::Statistics, false)]
    {
        let list = DECLARED.iter().find(|read| read.id == id).unwrap();
        for (maria, count) in [false, true].into_iter().flat_map(|maria| (1..=5).map(move |count| (maria, count))) {
            let budget = list.bounded(&CollectionBudget { page_rows: 2, ..Default::default() });
            let (mut reader, _) = reader(&budget, maria, true, true).await;
            reader.read = PagedRead::new(MysqlSnapshotKind::Catalog(kind), &budget);
            let indexes = ["a", "b", "c", "d", "e"][..count].iter().map(|name| index(name)).collect();
            reader.io.native.replies[3] = Ok(indexes);
            if by_table {
                reader.io.native.replies.insert(3, Ok(vec![table("orders")]));
            } else {
                reader.io.native.replies.insert(4, Ok(vec![]));
                if maria {
                    // After its histograms, MariaDB says what it couldn't read.
                    reader.io.native.replies.insert(5, Ok(vec![]));
                }
                // Nobody asks for the statistics with a profile.
                reader.connector = super::super::activity::tests::connector();
            }
            reader.describe().await.unwrap_or_else(|error| panic!("{id}, maria: {maria}, {count}: {error:?}"));
            reader.begin().await.unwrap();
            let mut pages = Vec::new();
            loop {
                let page = reader.next_batch().await;
                let page = page.unwrap_or_else(|error| panic!("{id}, maria: {maria}, {count}: {error:?}"));
                pages.push(page.rows.len());
                if page.complete {
                    break;
                }
            }
            assert!(pages.iter().all(|rows| *rows <= 2), "{id}, maria: {maria}, {count}: {pages:?}");
            assert_eq!(pages.iter().sum::<usize>(), count, "{id}, maria: {maria}: {pages:?}");
            assert!(reader.recheck().await.unwrap().unchanged, "{id}, maria: {maria}, {count}");
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
    }
}
/// At its end the read asks again which server answers. A list that left nothing for that would lose everything.
#[tokio::test]
async fn a_list_that_sends_every_statement_that_it_may_still_ends_with_its_answer() {
    use culprit_mysql_knowledge::{catalog::Kind, reads::DECLARED};
    let list = DECLARED.iter().find(|read| read.id == "mysql.tables").unwrap();
    // The tables, their rows, the tables again, and the rows of the one that somebody created. Each counts twice, and has
    // to leave room for the question which tables were locked. The first answer about the server can take one query more
    // than here.
    let max_queries = 15 + 3 * 4;
    for maria in [false, true] {
        let requested = CollectionBudget { max_queries, max_snapshot_rows: 1_000, ..Default::default() };
        let budget = list.bounded(&requested);
        let (mut reader, _) = reader(&budget, maria, true, true).await;
        reader.read = PagedRead::new(MysqlSnapshotKind::Catalog(Kind::Tables), &budget);
        let replies = &mut reader.io.native.replies;
        replies.remove(3);
        // On MariaDB, a table without a key can also be a locked one, so there the server is asked for its warnings.
        let has_key = Value::from(if maria { "0" } else { "1" });
        let table = |number| table(&format!("table_{number:03}")).with_fields(&[("has_pk", has_key.clone())]);
        for (tables, has_rows) in [(501..502, true), (0..502, false), (0..501, true), (0..501, false)] {
            if has_rows && maria {
                replies.insert(3, Ok(vec![]));
            }
            replies.insert(3, Ok(tables.map(table).collect()));
        }
        reader.describe().await.unwrap();
        assert_eq!(drain(&mut reader).await.unwrap().len(), 502);
        let complete = reader.recheck().await.unwrap();
        assert!(complete.unchanged);
        let without_a_question = if maria { 2 } else { 4 };
        assert_eq!(reader.query_count(), max_queries - 1 - without_a_question, "maria: {maria}");
        let [culprit_protocol::SnapshotScope::Available { part: None, .. }] = &complete.scopes[..] else {
            panic!("a whole list")
        };
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn a_caller_with_one_query_too_few_never_replaces_mandatory_final_execute_with_a_completed_header() {
    let mut budget = budget();
    budget.max_queries = 14;
    let (mut reader, _) = reader(&budget, false, true, true).await;
    reader.describe().await.unwrap();
    drain(&mut reader).await.unwrap();
    assert_eq!(CollectionStop::from_error(&reader.recheck().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(reader.query_count(), 14);
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn native_member_role_process_version_and_transport_changes_never_seal_the_provisional_settings() {
    for case in ["member", "role", "process", "version", "transport"] {
        let budget = budget();
        let (mut reader, _) = reader(&budget, false, true, true).await;
        match case {
            "member" => {
                reader.io.native.replies[5] = Ok(vec![
                    epoch(false)
                        .unwrap()
                        .remove(0)
                        .with_fields(&[("native_member", "f54a461c-0001-4000-8000-000000000002".into())]),
                ])
            }
            "role" => reader.io.native.replies[4] = context(UNTIL, false, true, false),
            "process" => {
                reader.io.native.replies[5] =
                    Ok(vec![epoch(false).unwrap().remove(0).with_fields(&[("uptime", 99u64.into())])])
            }
            "version" => {
                reader.io.native.replies[4] = Ok(vec![
                    context(UNTIL, false, true, true).unwrap().remove(0).with_fields(&[("version", "8.4.7".into())]),
                ])
            }
            "transport" => reader.io.native.change_generation_after = Some(4),
            _ => unreachable!(),
        }
        reader.describe().await.unwrap();
        let rows = drain(&mut reader).await;
        if case == "transport" {
            assert!(rows.is_err());
        } else {
            rows.unwrap();
            let refusal = reader.recheck().await.err().expect("changed native identity cannot authorize a final frame");
            if case == "version" {
                assert_eq!(CollectionStop::from_error(&refusal), CollectionStop::SourceChanged);
                assert_eq!(reader.query_count(), 15, "the native clock and version are read together");
            }
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn missing_or_cancelled_native_facts_and_retirement_keep_exact_failure_and_await_same_close() {
    for boundary in 0..6 {
        let budget = budget();
        let (mut reader, _) = reader(&budget, true, false, true).await;
        reader.io.native.replies[boundary] = Err(CollectionStop::Cancelled.error());
        reader.io.native.shutdown = Some(SourceShutdown::Unconfirmed);
        let result = reader.describe().await;
        if result.is_ok() && drain(&mut reader).await.is_ok() {
            assert!(reader.recheck().await.is_err());
        }
        assert_eq!(reader.io.native.queries.len(), boundary + 1);
        assert_eq!(reader.close().await, SourceShutdown::Unconfirmed);
        assert_eq!(reader.io.native.closed, 1);
    }
    let budget = budget();
    let (mut reader, _) = reader(&budget, false, true, true).await;
    reader.io.retire_after = Some(4);
    reader.describe().await.unwrap();
    assert!(drain(&mut reader).await.is_err());
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.query_count(), 12);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[test]
fn profile_caps_preserve_stricter_settings_budgets() {
    let cap = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(cap.max_queries, 15);
    assert_eq!(cap.max_snapshot_rows, 24);
    for flavor in [crate::Flavor::Mysql, crate::Flavor::Mariadb] {
        assert!(culprit_mysql_knowledge::operations::setting_names(flavor).count() <= cap.max_snapshot_rows as usize);
    }
    for mut budget in [
        CollectionBudget::upper_limits(),
        CollectionBudget { max_queries: 1, ..Default::default() },
        CollectionBudget { page_rows: 1, max_snapshot_rows: 1, ..Default::default() },
        CollectionBudget { page_bytes: 1024, total_bytes: 1024, ..Default::default() },
    ] {
        budget.max_sql_bytes = budget.max_sql_bytes.min(budget.total_bytes);
        budget.max_plan_bytes = budget.max_plan_bytes.min(budget.total_bytes);
        budget.validate().unwrap();
        let limited = bounded_budget(&budget);
        limited.validate().unwrap();
        assert_eq!(limited, limited.intersection(&budget));
    }
}

#[tokio::test]
async fn unsupported_versions_missing_native_member_and_denied_metadata_never_open_the_settings_body() {
    for case in ["old-mysql", "old-maria", "member", "denied", "clock", "null-role", "foreign-database"] {
        let budget = budget();
        let (mut reader, _) = reader(&budget, false, false, true).await;
        match case {
            "old-mysql" => {
                reader.io.native.replies[0] = Ok(vec![
                    context(FROM, false, false, true).unwrap().remove(0).with_fields(&[("version", "5.7.44".into())]),
                ])
            }
            "old-maria" => {
                reader.io.native.replies[0] = Ok(vec![
                    context(FROM, true, false, true)
                        .unwrap()
                        .remove(0)
                        .with_fields(&[("version", "11.4.9-MariaDB".into())]),
                ]);
                reader.io.native.replies[1] = epoch(true);
            }
            "member" => {
                reader.io.native.replies[1] =
                    Ok(vec![epoch(false).unwrap().remove(0).with_fields(&[("native_member", Value::Null)])])
            }
            "denied" => {
                reader.io.native.replies[1] =
                    Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "controlled denied metadata"))
            }
            "clock" => reader.io.native.replies[1] = Ok(vec![]),
            "null-role" => {
                reader.io.native.replies[0] = Ok(vec![
                    context(FROM, false, false, true).unwrap().remove(0).with_fields(&[("read_only", Value::Null)]),
                ])
            }
            "foreign-database" => {
                reader.io.native.replies[0] = Ok(vec![
                    context(FROM, false, false, true)
                        .unwrap()
                        .remove(0)
                        .with_fields(&[("database_name", "foreign".into())]),
                ])
            }
            _ => unreachable!(),
        }
        assert!(reader.describe().await.is_err(), "{case}");
        assert!(reader.io.native.queries.iter().all(|(sql, _, _)| !sql.starts_with("SHOW GLOBAL")), "{case}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn empty_and_late_native_responses_preserve_distinct_eof_and_no_final_recheck_after_error() {
    for late in [false, true] {
        let budget = budget();
        let (mut reader, _) = reader(&budget, false, false, true).await;
        if late {
            reader.io.late_failure = true;
        } else {
            reader.io.native.replies[3] = Ok(vec![]);
        }
        reader.describe().await.unwrap();
        if late {
            reader.begin().await.unwrap();
            assert!(!reader.next_batch().await.unwrap().complete);
            assert!(!reader.next_batch().await.unwrap().complete);
            assert_eq!(
                CollectionStop::from_error(&reader.next_batch().await.err().unwrap()),
                CollectionStop::SourceUnavailable
            );
            assert_eq!(reader.query_count(), 12);
        } else {
            assert!(drain(&mut reader).await.unwrap().is_empty());
            let complete = reader.recheck().await.unwrap();
            assert!(complete.unchanged);
            assert_eq!(complete.scopes.len(), 1);
            assert!(complete.scopes[0].is_whole());
            assert!(complete.execution.is_some());
            assert_eq!(reader.query_count(), 15);
        }
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn multi_native_batches_keep_only_the_original_task_generation_until_real_eof_restores_the_idle_reader() {
    let budget = budget();
    let (mut reader, _) = reader(&budget, false, true, true).await;
    reader.describe().await.unwrap();
    assert_eq!(reader.io.connection_generation(), Some(1));
    reader.begin().await.unwrap();
    let first = reader.next_batch().await.unwrap();
    assert_eq!(first.rows.len(), 1);
    assert!(!first.complete);
    assert_eq!(reader.query_count(), 12);
    assert_eq!(reader.io.connection_generation(), None, "the active task owns the native client");
    assert_eq!(snapshot_io::SnapshotIo::snapshot_generation(&reader.io), Some(1));
    let last = reader.next_batch().await.unwrap();
    assert_eq!(last.rows.len(), 1);
    assert!(last.complete);
    assert_eq!(reader.io.connection_generation(), Some(1), "only native EOF restores the original idle client");
    assert_eq!(reader.query_count(), 12, "native paging does not dispatch another SHOW or replace its client");
    let complete = reader.recheck().await.unwrap();
    assert!(complete.unchanged && complete.execution.is_some());
    assert_eq!(reader.query_count(), 15);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn unknown_or_replaced_generation_during_an_active_native_stream_never_borrows_the_old_acquisition() {
    for lost in [false, true] {
        let budget = budget();
        let (mut reader, _) = reader(&budget, false, true, true).await;
        reader.io.stream_transition = Some(if lost { None } else { Some(2) });
        reader.describe().await.unwrap();
        reader.begin().await.unwrap();
        assert!(!reader.next_batch().await.unwrap().complete);
        assert!(reader.next_batch().await.is_err());
        assert_eq!(reader.io.connection_generation(), None);
        assert_eq!(snapshot_io::SnapshotIo::snapshot_generation(&reader.io), None);
        assert!(reader.recheck().await.is_err());
        assert_eq!(reader.query_count(), 12);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn the_same_settings_read_cannot_queue_a_second_show_or_finalize_before_native_eof() {
    let budget = budget();
    let (mut reader, _) = reader(&budget, false, true, true).await;
    reader.describe().await.unwrap();
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.query_count(), 11);
    reader.begin().await.unwrap();
    assert!(reader.begin().await.is_err());
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.query_count(), 11);
    assert!(!reader.next_batch().await.unwrap().complete);
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.query_count(), 12);
    assert!(reader.next_batch().await.unwrap().complete);
    assert!(reader.recheck().await.unwrap().unchanged);
    assert!(reader.recheck().await.is_err());
    assert!(reader.begin().await.is_err());
    assert_eq!(reader.query_count(), 15);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn losing_the_original_generation_during_the_final_settings_read_stops_before_another_query() {
    let budget = budget();
    let (mut reader, _) = reader(&budget, true, true, true).await;
    reader.describe().await.unwrap();
    drain(&mut reader).await.unwrap();
    let first_final_query = reader.io.native.queries.len() + 1;
    reader.io.native.change_generation_after = Some(first_final_query);
    let error = reader.recheck().await.err().expect("the final clock belongs to another connection");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(reader.io.native.queries.len(), first_final_query);
    assert!(reader.recheck().await.is_err());
    assert_eq!(reader.io.native.queries.len(), first_final_query);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(reader.io.native.closed, 1);
}
