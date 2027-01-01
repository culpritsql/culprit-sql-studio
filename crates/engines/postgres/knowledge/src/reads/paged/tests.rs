mod boundaries;

use super::*;
use crate::{
    family::catalog::CatalogRow,
    fixtures::{
        scripted::{Reader, member_at},
        statement_rows::{fields, metadata, row, row_with_stats_since},
    },
    instance::StatementCatalog,
    reads::declaration::CATALOG,
    statements::shipped_catalog,
};
use culprit_model::{Counter, ResetMarker, coverage::ListedTables};
use culprit_protocol::{
    CatalogDefinitionKind, EarlierTotals, StatementCounterBlock, StatementPopulation,
    query_definitions::seen::SeenStatement,
};

fn request(read: PageRead) -> PageRequest {
    PageRequest {
        owner: crate::reads::fixture_owner(),
        subject: CollectionSubject::Database,
        budget: CollectionBudget::upper_limits(),
        host: "localhost".into(),
        port: 5432,
        read,
        approved: None,
        earlier: None,
    }
}

fn header(which: PageRead, meta: &Metadata) -> PageHeader {
    request(which).header(meta, meta.database.clone().into(), None).unwrap()
}

#[test]
fn postgres_statement_page_requires_the_original_database_and_postmaster() {
    let meta = metadata(180_000);
    let page = header(PageRead::StatementCounters, &meta);
    let sample = crate::statements::counters(&row(), &meta).unwrap();
    let known = sample.clone();
    let qualify = |sample| {
        let block = StatementCounterBlock { samples: vec![known.clone(), sample], earlier: None };
        page.qualify(PageRow::StatementCounters(Box::new(block)))
    };
    assert!(qualify(sample.clone()).is_ok());
    for (key, value) in [("dbid", "16385"), ("postmaster_started_at", "2020-01-01T04:00:00Z")] {
        let mut other = sample.clone();
        other.identity.qualifiers.insert(key.into(), value.into());
        assert!(other.is_valid());
        assert!(qualify(other).is_err(), "{key}");
    }
    let mut other = sample;
    other.identity.qualifiers.remove("postmaster_started_at");
    assert!(qualify(other).is_err());
}

#[test]
fn postgres_catalog_page_checks_the_original_object_and_database_beyond_the_view_name() {
    let meta = metadata(180_000);
    let kind = CatalogDefinitionKind::ForeignKeys;
    let page = header(PageRead::ForeignKeys, &meta);
    let admit = |recorded, database: &str| {
        let row = CatalogRow {
            native_id: "17233".into(),
            properties: Default::default(),
            definition: None,
            has_definition: false,
            digests: Default::default(),
        }
        .bind(recorded, database)
        .unwrap();
        page.qualify(PageRow::Catalog(kind, culprit_model::catalog::CatalogEvidence::Definition(Box::new(row))))
    };
    assert!(admit(kind, "16384").is_ok());
    assert!(admit(kind, "16385").is_err());
    assert!(admit(CatalogDefinitionKind::Checks, "16384").is_err());
}

#[test]
fn postgres_operational_page_rejects_relabelled_and_unselected_counter_sets() {
    use crate::operational::{Selection, decode};
    let meta = metadata(180_000);
    let page = header(PageRead::Operational, &meta);
    let (source, counters) = decode(
        &fields(&[
            ("native_source", Some("pg_stat_database")),
            ("native_values", Some(r#"{"datname":"app","deadlocks":0,"stats_reset":"2020-01-01T05:30:00Z"}"#)),
        ]),
        &meta,
        Selection::Database,
    )
    .unwrap();
    assert!(page.qualify(PageRow::Counters(source.clone(), counters.clone())).is_ok());
    assert!(page.qualify(PageRow::Counters("pg_database".into(), counters.clone())).is_err());
    let mut other = counters.clone();
    other.identity.qualifiers.insert("dbid".into(), "16385".into());
    assert!(page.qualify(PageRow::Counters(source, other)).is_err());

    let (instance, archiver) = decode(
        &fields(&[
            ("native_source", Some("pg_stat_archiver")),
            (
                "native_values",
                Some(r#"{"archived_count":42,"failed_count":null,"stats_reset":"2020-01-01T05:30:00Z"}"#),
            ),
        ]),
        &meta,
        Selection::Instance,
    )
    .unwrap();
    assert!(page.qualify(PageRow::Counters(instance, archiver)).is_err());
}

struct Capture;
impl culprit_protocol::query_definitions::DefinitionSource for Capture {
    fn scoped_definition(
        &self,
        domain: &'static str,
        identity: &impl serde::Serialize,
    ) -> culprit_model::Result<String> {
        culprit_protocol::capture_digest(&(domain, identity))
    }
}

#[test]
fn postgres_sql_text_cannot_follow_a_substituted_statement_key() {
    let meta = metadata(180_000);
    let page = header(PageRead::StatementDefinitions, &meta);
    let statement = fields(&[
        ("dbid", Some("16384")),
        ("userid", Some("10")),
        ("queryid", Some("-42")),
        ("toplevel", Some("false")),
        ("query", Some("select 1")),
        ("source_text_bytes", Some("8")),
    ]);
    let captured = crate::statements::definition(&statement, &meta).unwrap();
    let key = captured.identity().clone();
    let positive = page.statement(captured, &Capture).unwrap();
    assert_eq!(positive.identity, key);
    let original = crate::family::statements::definition(&statement, "query").unwrap();
    let bind = |identity| original.clone().capture("dbid", identity).and_then(|row| page.statement(row, &Capture));
    assert!(positive.is_valid() && positive.matches_source(&Capture).unwrap());
    assert_eq!(positive.source_text_bytes.as_deref(), Some("8"));
    for (version, tables) in [(170_010, "numbers"), (180_000, "names")] {
        let page = header(PageRead::StatementDefinitions, &metadata(version));
        let captured = crate::statements::definition(&statement, &meta).unwrap();
        let saved = page.statement(captured, &Capture).unwrap();
        assert_eq!(saved.context, [("queryid-tables".into(), tables.into())].into(), "{version}");
    }
    for (field, foreign) in
        [("userid", "11"), ("dbid", "16385"), ("toplevel", "true"), ("postmaster_started_at", "2021-01-01T04:00:00Z")]
    {
        let mut changed = key.clone();
        changed.qualifiers.insert(field.into(), foreign.into());
        assert!(bind(changed).is_err(), "{field}");
    }
    let mut another = key.clone();
    another.query_id = "-43".into();
    assert!(bind(another).is_err());
    assert!(
        header(PageRead::StatementCounters, &meta).statement(original.capture("dbid", key).unwrap(), &Capture).is_err()
    );
}

/// Only statements share a record. Every other row of the server is a record of its own.
#[test]
fn a_page_takes_as_many_rows_as_its_records_can_carry() {
    let budget = CollectionBudget { max_snapshot_rows: 4, page_rows: 500, ..Default::default() };
    let rows = |read: PageRead| row_limit(read.page(), &budget);
    assert_eq!(
        [rows(PageRead::StatementCounters), rows(PageRead::StatementDefinitions), rows(PageRead::Replication)],
        [200, 4, 4]
    );
}

/// An entry can't have started after it was read. An approved read refuses such a row, because it vouches for the entry.
#[tokio::test]
async fn only_an_approved_read_of_the_counters_vouches_for_the_start_of_an_entry() {
    let meta = metadata(180_000);
    let mut reader =
        Reader { replies: [Ok(vec![member_at("192.0.2.8", "2020-01-02T00:00:01Z")])].into(), ..Default::default() };
    let approved = native::local_context::Context::observe(&mut reader, &meta).await.unwrap();
    assert!(approved.is_some());
    let decoded = |acquisition, row| {
        let work = native::statements::selected_work(&meta).unwrap();
        let mut page = PageObservation {
            request: request(PageRead::StatementCounters),
            metadata: meta.clone(),
            instance: None,
            memory_access: native::memory::Access::Unsupported,
            acquisition,
            rows_read: 0,
            list: None,
            sequences: None,
            statements: Some(StatementRead::new(work, MeasurementScope::Database, None, None)),
            unread_texts: None,
        };
        page.decode(&[row], true).is_ok()
    };
    let too_late = row_with_stats_since("2020-01-03T00:00:00Z");
    assert!(decoded(None, row()) && decoded(None, too_late.clone()));
    assert!(!decoded(approved, too_late));
}

/// `reset` is when the server last set all counters to zero, if it says so.
fn statement(id: &str, at: &str, calls: &str, reset: Option<&str>) -> Row {
    let mut row = vec![
        ("userid", Some("10")),
        ("dbid", Some("16384")),
        ("queryid", Some(id)),
        ("observed_at", Some(at)),
        ("calls", Some(calls)),
    ];
    if reset.is_some() {
        row.extend([("all_reset", reset), ("removals", Some("3"))]);
    }
    fields(&row)
}

/// Two reads of an upgraded server that still has version 1.8 of the extension. `told` adds the view of a newer one that
/// says since when the server counts.
fn two_reads(told: bool) -> [(StatementCounterBlock, StatementPopulation); 2] {
    let extension = StatementCatalog { info: told, ..metadata(130_000).statements.unwrap() };
    let meta = Metadata { statements: Some(extension), ..metadata(180_000) };
    let owner = crate::reads::fixture_owner();
    let sql = native::statements::query(&meta, false, None, 10, 1_000, owner.spec()).unwrap();
    assert_eq!(sql.contains("pg_stat_statements_info"), told, "{sql}");

    let mut earlier = None;
    [("2020-01-02T00:00:00Z", "2"), ("2020-01-02T00:05:00Z", "7")].map(|(at, calls)| {
        let row = statement("42", at, calls, told.then_some("2020-01-01T12:00:00Z"));
        let work = native::statements::selected_work(&meta).unwrap();
        let mut read = StatementRead::new(work, MeasurementScope::Database, earlier.take(), None);
        let records = rows::statements(&mut read, &[row], true, &meta, false).unwrap();
        earlier = read.remembered().map(Arc::new);
        let Ok([PageRow::StatementCounters(listed), PageRow::StatementPopulation(all)]) =
            <[PageRow; 2]>::try_from(records)
        else {
            panic!("one block of statements and one record of all");
        };
        (*listed, *all)
    })
}

/// The difference to the read before would be wrong if the server had set its counters to zero in between.
#[test]
fn a_server_that_doesnt_tell_since_when_it_counts_leaves_its_start_open() {
    for (listed, all) in two_reads(false) {
        assert_eq!((all.reset, all.removals, all.since), (ResetMarker::Unknown, None, None));
        assert_eq!(listed.earlier, None);
        assert_eq!(listed.samples[0].reset, ResetMarker::Unknown);
    }

    let [(first, alone), (second, compared)] = two_reads(true);
    let start = ResetMarker::At(culprit_model::time::canonical_time("2020-01-01T12:00:00Z").unwrap());
    assert_eq!((&alone.reset, alone.removals, &alone.since), (&start, Some(Counter::new(3)), &None));
    assert_eq!((&compared.reset, compared.removals), (&start, Some(Counter::new(3))));
    assert_eq!(compared.since.unwrap().observed_at, first.samples[0].observed_at);
    let counted = EarlierTotals::Counted { reset: ResetMarker::Unknown, totals: first.samples[0].totals.clone() };
    assert_eq!(second.earlier, Some(vec![counted]));
}

#[test]
fn the_sums_of_all_statements_belong_to_the_database_that_was_read() {
    let page = header(PageRead::StatementCounters, &metadata(180_000));
    let [(_, all), _] = two_reads(false);
    let held = |scope| {
        let all = StatementPopulation { scope, ..all.clone() };
        page.qualify(PageRow::StatementPopulation(Box::new(all))).is_ok()
    };
    assert!(held(MeasurementScope::Database));
    assert!(!held(MeasurementScope::Server));
}

/// The server goes through every entry for each read of them.
#[test]
fn the_server_is_checked_before_and_after_a_read_of_up_to_100_000_entries() {
    let checked = |entries| {
        let extension = StatementCatalog { max_entries: Some(entries), ..shipped_catalog(180_000) };
        request(PageRead::StatementCounters)
            .brackets_owner(&Metadata { statements: Some(extension), ..metadata(180_000) })
    };
    assert!(checked(100_000));
    assert!(!checked(100_001));
}

/// Without a start to compare with, two hours would be a long time to wait for the statements that don't run.
#[tokio::test]
async fn a_reset_a_restart_or_a_broken_full_list_brings_every_statement_again_right_away() {
    const FULL: &str = "2020-01-02T00:00:00Z";
    const RESET: &str = "2020-01-01T12:00:00Z";
    let server = metadata(180_000);
    // Of two statements only the second runs. A read that breaks off leaves nothing for the next one.
    let read = async |meta: &Metadata, earlier: Option<&Arc<EarlierStatements>>, at: &str, reset: &str, calls: &str| {
        let request = PageRequest { earlier: earlier.cloned(), ..request(PageRead::StatementCounters) };
        let (_, _, mut page) = request.describe(&mut Reader::default(), meta.clone(), None).await.unwrap();
        let rows = [statement("1", at, "5", Some(reset)), statement("2", at, calls, Some(reset))];
        let (mut listed, mut compared) = (0, false);
        for record in page.decode(&rows, true).unwrap() {
            match record {
                PageRow::StatementCounters(block) => listed += block.samples.len(),
                PageRow::StatementPopulation(all) => compared = all.since.is_some(),
                _ => panic!("only counters"),
            }
        }
        (listed, compared, page.remembered().unwrap())
    };
    let (listed, compared, first) = read(&server, None, FULL, RESET, "7").await;
    assert_eq!((listed, compared), (2, false));
    let soon = "2020-01-02T00:05:00Z";
    let (listed, compared, last) = read(&server, Some(&first), soon, RESET, "8").await;
    assert_eq!((listed, compared), (1, true), "nothing happened, so only the second one is listed");

    let (listed, compared, _) = read(&server, Some(&first), soon, soon, "1").await;
    assert_eq!((listed, compared), (2, false), "after a reset");
    // When one process crashes, the server starts its shared memory anew, and says nothing about it in its own start.
    let (listed, compared, _) = read(&server, Some(&first), soon, "2020-01-02T00:03:00Z", "50").await;
    assert_eq!((listed, compared), (2, false), "after a crash, although the statement has a higher number than before");
    let restarted = Metadata { started_at: "2020-01-02T00:03:00Z".into(), ..server.clone() };
    let (listed, compared, _) = read(&restarted, Some(&first), soon, RESET, "8").await;
    assert_eq!((listed, compared), (2, false), "after a restart, which keeps the counters");

    let (listed, _, _) = read(&server, Some(&last), "2020-01-02T02:00:00Z", RESET, "9").await;
    assert_eq!(listed, 2, "it breaks off after its last row, so nobody remembers it");
    let (listed, compared, full) = read(&server, Some(&last), "2020-01-02T02:05:00Z", RESET, "9").await;
    assert_eq!((listed, compared), (2, true), "the next read is a full list again");
    let (listed, compared, _) = read(&server, Some(&full), "2020-01-02T02:10:00Z", RESET, "10").await;
    assert_eq!((listed, compared), (1, true));
}

/// What a page asks the server about itself: once before its rows and once after them.
fn names_itself(which: PageRead, server: &Metadata) -> Option<Result<Vec<Row>>> {
    matches!(which.page().names_its_server, NamesItsServer::Always)
        .then(|| Ok(vec![member_at("192.0.2.8", &server.at)]))
}

/// A capture that reaches its row limit keeps the rows that it has. One statement reads all sources of a union, so a row
/// that it left out can belong to any of them.
#[tokio::test]
async fn a_statement_that_left_out_rows_leaves_no_source_complete() {
    let server = metadata(180_000);
    let scopes = async |which, rows: usize| {
        let budget = CollectionBudget { max_snapshot_rows: 2, ..CollectionBudget::upper_limits() };
        let request = PageRequest { budget, ..request(which) };
        let mut reader = Reader { replies: names_itself(which, &server).into_iter().collect(), ..Reader::default() };
        let (_, statement, mut page) = request.describe(&mut reader, server.clone(), None).await.unwrap();
        assert_eq!(statement.limit, 3, "one row more says whether there are more");
        page.rows_read = rows;
        let at_the_end = names_itself(which, &server).unwrap_or_else(|| Ok(vec![nothing_withheld()]));
        let mut reader = Reader { replies: [at_the_end].into(), ..Reader::default() };
        let told = page.recheck(&mut reader, server.clone()).await.unwrap().scopes.into_iter();
        let told = told.map(|scope| match &scope {
            SnapshotScope::Available { part, .. } => (scope.is_whole(), part.clone()),
            _ => panic!("the server has all of them"),
        });
        told.collect::<Vec<_>>()
    };
    assert_eq!(scopes(PageRead::Settings, 2).await, [(true, None)]);
    assert_eq!(scopes(PageRead::Settings, 3).await, [(false, Some(SourcePart::FirstRows { of: None }))]);
    for (rows, all) in [(2, (true, None)), (3, (false, Some(SourcePart::UnknownRest)))] {
        let told = scopes(PageRead::Operational, rows).await;
        assert!(told.len() > 1 && told.iter().all(|scope| *scope == all), "{told:?}");
    }
}

fn withheld(names: [&str; 3]) -> Row {
    let told = ["tables", "filtered", "sequences"].map(|kind| {
        let is_withheld = if names.contains(&kind) { "t" } else { "f" };
        (kind.to_owned(), Some(is_withheld.to_owned()))
    });
    Row::from_fields(told)
}

fn nothing_withheld() -> Row {
    withheld([""; 3])
}

/// The server sends the rest of the list as if that were all. A database with one table that the login can't read still
/// has statistics of all others.
#[tokio::test]
async fn a_list_that_the_server_shortens_keeps_its_rows_and_names_the_right_that_shows_them_all() {
    let server = metadata(180_000);
    let statistics = PageRead::Statistics;
    let whole = || Ok(vec![nothing_withheld()]);
    let lacks = |name| Ok(vec![withheld([name, "", ""])]);
    let lacking = |right: &'static str| (false, Some(SourceFailure::missing(&[right])), None);
    let complete = || (true, None, None);
    for (which, told, expected) in [
        (statistics, whole(), complete()),
        (statistics, lacks("tables"), lacking("SELECT ON ALL TABLES")),
        (statistics, lacks("filtered"), lacking("BYPASSRLS")),
        (statistics, lacks("sequences"), complete()),
        (PageRead::Sequences, whole(), complete()),
        (PageRead::Sequences, lacks("sequences"), lacking("SELECT ON ALL SEQUENCES")),
        (PageRead::Sequences, lacks("tables"), complete()),
        // Nobody knows whether a right is missing.
        (PageRead::Sequences, Err(CollectionStop::TimedOut.error()), (false, None, Some("SELECT ON ALL SEQUENCES"))),
    ] {
        let itself = || names_itself(which, &server);
        let mut reader = Reader { replies: itself().into_iter().collect(), ..Reader::default() };
        let (_, _, page) = request(which).describe(&mut reader, server.clone(), None).await.unwrap();
        let mut reader = Reader { replies: [told].into_iter().chain(itself()).collect(), ..Reader::default() };
        let scopes = page.recheck(&mut reader, server.clone()).await.unwrap().scopes;
        let [scope @ SnapshotScope::Available { failure, unproven_right, .. }] = scopes.as_slice() else {
            panic!("it has one list")
        };
        assert_eq!((scope.is_whole(), failure.clone(), *unproven_right), expected);
        let asked = reader.calls.iter().filter(|sql| **sql == crate::family::catalog::withheld_sql()).count();
        assert_eq!((asked, reader.calls.len()), (1, 1 + usize::from(itself().is_some())), "one question at the end");
    }
}

/// Without an order the server picks which rows a limit keeps, and the next capture can have other ones.
#[test]
fn a_part_of_a_list_has_the_order_of_its_tables_and_ends_before_its_statement_has_to() {
    use crate::catalog_scan::{ListPart, OfTables, SizeRead, Which, index_query, table_query};
    let part = |of| Which::Part(ListPart { of, rows: 7, within: Duration::from_millis(600) });
    let tables = |which| table_query(180_000, SizeRead::CatalogEstimate, which);
    let indexes = |which| index_query(180_000, false, which);
    type Statement<'a> = &'a dyn Fn(Which) -> String;
    for (list, table) in [(&tables as Statement, "k.oid"), (&indexes, "of_table.indrelid")] {
        for (of, these) in [
            (OfTables::Every, String::new()),
            (OfTables::Between(5, 9), format!(" AND {table} BETWEEN 5 AND 9")),
            (OfTables::These, format!(" AND {table} = ANY ($1::bigint[]::oid[])")),
        ] {
            let sql = list(part(of));
            let first = format!("!~ '^pg_(toast|temp)'{these} ORDER BY {table}, k.oid LIMIT 7) part");
            assert!(sql.contains(&first) && sql.ends_with("ORDER BY listed.place"), "{sql}");
            assert!(sql.contains("placed.place = 1 OR clock_timestamp() < statement_timestamp() + interval '600 ms'"));
        }
        let of_a_scan = list(Which::First(7));
        let first = "DESC,k.oid DESC LIMIT 7) listed";
        assert!(of_a_scan.ends_with("ORDER BY listed.oid") && of_a_scan.contains(first), "{of_a_scan}");
    }
}

const TOOK: Took = Took { statement: Duration::from_millis(10), read: Duration::from_millis(100) };

/// A server with these tables, of which each has one index with its number and 100,000.
struct Tables(Vec<(u32, &'static str)>);
impl Tables {
    fn numbered(count: u32) -> Self {
        Self((1..=count).map(|oid| (oid, "t")).collect())
    }

    /// What it answers to a statement of a list. `looks_up` is how many relations it manages in its time.
    fn answer(&self, statement: &PageStatement, looks_up: usize) -> Vec<Row> {
        let sql = &statement.sql;
        let names = sql.starts_with("SELECT k.oid::text AS table_oid");
        let asked = |oid: u32| match &statement.parameter {
            Some(ArrayParameter::Signed(these)) => these.contains(&oid.into()),
            _ => sql.split_once(" BETWEEN ").is_none_or(|(_, between)| {
                let numbers = between.split([' ', ')']).filter_map(|word| word.parse::<u32>().ok());
                let ends: Vec<_> = numbers.take(2).collect();
                (ends[0]..=ends[1]).contains(&oid)
            }),
        };
        let these: Vec<_> = self.0.iter().filter(|(oid, _)| names || asked(*oid)).collect();
        let all = these.len().to_string();
        let row = |(oid, name): &&(u32, &str)| {
            let (table, index) = (oid.to_string(), (oid + 100_000).to_string());
            let table_key = if sql.contains(" AS relation_id") { "relation_id" } else { "table_oid" };
            fields(&[
                (table_key, Some(table.as_str())),
                ("index_oid", Some(index.as_str())),
                ("schema_name", Some("public")),
                ("table_name", Some(name)),
                ("index_name", Some("by_day")),
                ("has_predicate", Some("f")),
                ("native_stats", Some("{\"seq_scan\":1}")),
                ("all_rows", Some(all.as_str())),
            ])
        };
        these.iter().take(if names { usize::MAX } else { looks_up.min(statement.limit) }).map(row).collect()
    }
}

/// How many rows each statement of the read saved, and what the list lacks. `change` happens before the last question.
async fn listed_in(
    which: PageRead,
    mut server: Tables,
    (rows, looks_up): (u32, usize),
    change: impl FnOnce(&mut Tables),
) -> Result<(Vec<usize>, Option<SourcePart>)> {
    let budget = CollectionBudget { max_snapshot_rows: rows, ..CATALOG };
    let (io, metadata) = (&mut Reader::default(), metadata(180_000));
    let request = PageRequest { budget, ..request(which) };
    let (_, statement, mut page) = request.describe(io, metadata.clone(), None).await?;
    let (mut statement, mut saved, mut change) = (Some(statement), vec![], Some(change));
    let mut asked = 0;
    while let Some(sent) = statement {
        let answer = server.answer(&sent, looks_up);
        saved.push(page.decode(&answer, true)?.len());
        asked += answer.len();
        if asked >= 2 * server.0.len()
            && let Some(change) = change.take()
        {
            change(&mut server);
        }
        statement = page.next_statement(TOOK);
    }
    let mut scope = page.recheck(io, metadata).await?.scopes.remove(0);
    let SnapshotScope::Available { part, .. } = &mut scope else { panic!("the server has it") };
    let part = part.take();
    assert!(scope.is_whole(), "what it lacks is said in its part");
    Ok((saved, part))
}

#[tokio::test]
async fn a_long_list_is_read_in_parts_and_a_short_one_in_one_statement() {
    for which in [PageRead::Tables, PageRead::Indexes] {
        let read = async |tables, limits| listed_in(which, Tables::numbered(tables), limits, |_| {}).await.unwrap();
        let all = (100_000, usize::MAX);
        assert_eq!(read(0, all).await, (vec![0, 0], None));
        assert_eq!(read(500, all).await, (vec![0, 500], None));
        assert_eq!(read(1_200, all).await, (vec![0, 500, 500, 200, 0], None));
        // The capture has no place for more, or the server stopped looking them up in time.
        let first = |read, of, stopped| Some(SourcePart::Tables(ListedTables::First { read, of, stopped }));
        assert_eq!(
            read(1_200, (700, usize::MAX)).await,
            (vec![0, 500, 200], first(700, 1_200, CollectionStop::RowLimit))
        );
        assert_eq!(read(1_200, (100_000, 300)).await, (vec![0, 300], first(299, 1_200, CollectionStop::TimedOut)));
    }
}

/// A renamed table is still there, and its rows say what was true when they were read.
#[tokio::test]
async fn a_table_that_is_gone_is_named_by_its_number_a_new_one_is_read_and_a_renamed_one_keeps_its_rows() {
    for which in [PageRead::Tables, PageRead::Indexes] {
        let (saved, part) = listed_in(which, Tables::numbered(1_200), (100_000, usize::MAX), |server| {
            server.0[6].1 = "t_old";
            server.0.remove(9);
            server.0.push((5_000, "t"));
        })
        .await
        .unwrap();
        assert_eq!(saved, [0, 500, 500, 200, 0, 1]);
        let gone = ListedTables::Without { gone: vec!["10".into()] };
        assert_eq!(part, Some(SourcePart::Tables(gone)));
    }
}

#[tokio::test]
async fn a_row_of_a_list_without_the_number_of_all_rows_is_refused() {
    let request = PageRequest { budget: CATALOG, ..request(PageRead::Tables) };
    let (_, names, mut page) = request.describe(&mut Reader::default(), metadata(180_000), None).await.unwrap();
    let server = Tables::numbered(1);
    page.decode(&server.answer(&names, 1), true).unwrap();
    let rows = page.next_statement(TOOK).unwrap();
    let row = server.answer(&rows, 1).remove(0);
    let without = Row::from_fields(
        ["relation_id", "schema_name", "table_name", "native_stats"].map(|name| (name.to_owned(), row.text(name))),
    );
    assert_eq!(CollectionStop::from_error(&page.decode(&[without], true).err().unwrap()), CollectionStop::InvalidPage);
}

/// Two captures of the same server, and the first one left out a statement. In the second one it isn't a new statement.
#[tokio::test]
async fn a_statement_that_a_capture_left_out_has_not_started_in_the_next_one() {
    let server = metadata(150_000);
    let rows = ["1", "2"].map(|id| statement(id, "2020-01-02T00:00:00Z", "5", None));
    let work = ["w0", "w1", "w2", "w3", "w4"].map(|place| (place, Some("5")));
    let survey = fields(&[&work[..], &[("statements", Some("2")), ("calls", Some("10"))]].concat());
    for (places, remembers) in [(1, false), (2, true)] {
        let budget =
            CollectionBudget { max_snapshot_rows: places + 2, page_rows: 1, ..CollectionBudget::upper_limits() };
        let request = PageRequest { budget, ..request(PageRead::StatementCounters) };
        let mut reader = Reader { replies: [Ok(vec![survey.clone()])].into(), ..Default::default() };
        let (_, _, mut page) = request.describe(&mut reader, server.clone(), None).await.unwrap();
        page.decode(&rows, true).unwrap();
        assert_eq!(page.remembered().is_some(), remembers, "{places}");
    }
}

/// What the polls have learned from sessions: the SQL of every statement but the second one.
struct Sessions(CollectionTarget);

#[async_trait::async_trait]
impl SeenStatements for Sessions {
    async fn known(&self, database: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        assert_eq!(*database, self.0);
        let seen = |id: &String| SeenStatement {
            query_id: id.clone(),
            user_id: "10".into(),
            seen_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00Z").unwrap(),
            origin: culprit_model::workload::StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            sql: culprit_model::plan::DefinitionPayload::from_redacted_text(format!("SELECT {id}")),
        };
        Ok(ids.iter().map(|id| (id != "2").then(|| seen(id))).collect())
    }
    async fn keep(&self, _: &CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        panic!("a read of the counters only asks what the polls have learned")
    }
}

/// Without their SQL, the heaviest statements of an hour were numbers that nobody could look up.
#[tokio::test]
async fn a_read_of_the_counters_brings_the_sql_of_its_leading_statements_with_it() {
    let known = async |meta: &Metadata| {
        let (page, _, mut read) =
            request(PageRead::StatementCounters).describe(&mut Reader::default(), meta.clone(), None).await.unwrap();
        let row = |id, calls| statement(id, "2020-01-02T00:00:00Z", calls, None);
        read.decode(&[row("1", "5"), row("2", "7")], false).unwrap();
        read.decode(&[row("3", "9")], true).unwrap();
        let sessions = Sessions(meta.database.clone().into());
        let Some(PageRow::ShownStatements(known)) = read.known_statements(&sessions).await else {
            panic!("somebody knows two of them")
        };
        assert!(page.qualify(PageRow::ShownStatements(known)).is_ok());
        let Some(PageRow::ShownStatements(known)) = read.known_statements(&sessions).await else { panic!() };
        known
    };
    let meta = metadata(180_000);
    for (version, tables) in [(170_010, "numbers"), (180_000, "names")] {
        let meta = metadata(version);
        let shown = header(PageRead::StatementCounters, &meta).shown(known(&meta).await, &Capture).unwrap();
        assert!(shown.is_valid());
        let texts: Vec<_> = shown.definitions.iter().map(|one| one.sql.whole_text().unwrap()).collect();
        assert_eq!(texts, ["SELECT 3", "SELECT 1"], "most calls first");
        assert!(shown.definitions.iter().all(|one| one.matches_source(&Capture).unwrap()));
        assert_eq!(shown.definitions[0].context, [("queryid-tables".into(), tables.into())].into(), "{version}");
    }
    let restarted = Metadata { started_at: "2020-01-01T04:00:00Z".into(), ..meta.clone() };
    let refuses = |page: PageHeader, known: Vec<_>| page.shown(known, &Capture).is_err();
    assert!(refuses(header(PageRead::StatementCounters, &restarted), known(&meta).await));
    assert!(refuses(header(PageRead::StatementDefinitions, &meta), known(&meta).await));
    let foreign = PageRow::ShownStatements(known(&meta).await);
    assert!(header(PageRead::StatementCounters, &restarted).qualify(foreign).is_err());
}

/// Two captures of a database can differ in what its server measured while the schema is the same.
#[test]
fn only_the_statistics_of_a_column_are_measured() {
    use culprit_model::catalog::CatalogEvidence;
    let server = metadata(180_000);
    let answering = Answering { server: &server, grammar: crate::reads::fixture_owner().grammar(), is_named: false };
    for (read, is_measured) in [(PageRead::Columns, false), (PageRead::Triggers, false), (PageRead::Statistics, true)] {
        let Form::Once(once) = &read.page().form else { panic!("{read:?} is one statement") };
        let read = crate::reads::Read::Page(read);
        let (sent, recorded) = (read.declared().statements(&180_000).unwrap(), read.recorded(180_000, false));
        let listed = sent.iter().find_map(|sql| recorded.rows(sql)).unwrap();
        let PageRow::Catalog(_, row) = (once.decode)(&listed[0], &answering).unwrap() else {
            panic!("{read:?} lists definitions")
        };
        assert_eq!(matches!(row, CatalogEvidence::Counters(_)), is_measured, "{read:?}");
    }
}

/// A list without an approval sends the statement that names its server too, so its row has to have it.
#[test]
fn a_page_names_its_server_if_it_always_does_or_can_be_approved() {
    use crate::reads::{declaration::SINCE_16, page::Page};
    let names = |names_its_server, approved, version| {
        let tables = <crate::reads::pages::tables::Tables as crate::reads::declaration::PagedRead>::PAGE;
        statements::names_instance(&Page { names_its_server, ..tables }, approved, version)
    };
    let unmeasured = |_: &Metadata| Err(native::invalid());
    for (kind, approved, version, expected) in [
        (NamesItsServer::IsItself, None, 180_000, true),
        (NamesItsServer::Always, None, 180_000, true),
        (NamesItsServer::If(|_| Ok(())), None, 180_000, true),
        (NamesItsServer::If(unmeasured), None, 180_000, false),
        (NamesItsServer::If(unmeasured), Some(SINCE_16), 180_000, true),
        (NamesItsServer::Approved, None, 180_000, false),
        (NamesItsServer::Approved, Some(SINCE_16), 180_000, true),
        (NamesItsServer::Approved, Some(SINCE_16), 150_000, false),
    ] {
        assert_eq!(names(kind, approved, version), expected, "{approved:?} on {version}");
    }
}
