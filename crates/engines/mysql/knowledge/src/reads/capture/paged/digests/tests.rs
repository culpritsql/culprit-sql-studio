use super::*;
use crate::reads::{
    Flavor, capture::paged::Statement, native::activity::test_support, session::Value, testing::complete,
};
use crate::{digest_history::DigestDefinition, prepared_runs};
use culprit_check_kit::statement_changes::places;
use culprit_model::coverage::PreparedRuns;
use culprit_model::{
    DatabaseIdentity,
    runtime_measurement::{MeasurementValue, RuntimeMetricUnit},
};
use culprit_protocol::{EarlierTotals, StatementCounterSample, StatementPopulation};

const COLUMNS: [&str; 7] = [
    "COUNT_STAR",
    "SUM_TIMER_WAIT",
    "SUM_ROWS_EXAMINED",
    "SUM_ROWS_AFFECTED",
    "SUM_CREATED_TMP_DISK_TABLES",
    "SUM_SORT_MERGE_PASSES",
    "SUM_ERRORS",
];
/// 2020-01-01T00:00:00Z, long before the reads.
const BEGAN: u64 = 1_577_836_800_000_000;
/// Two records of five digests besides the one with the sums and the one for the SQL of some.
const BUDGET: CollectionBudget = CollectionBudget { max_snapshot_rows: 4, page_rows: 5, ..STANDARD };
const STANDARD: CollectionBudget = CollectionBudget::upper_limits();
const PLACES: u32 = 10;

/// A server that goes through its digests as the queries of the read ask it to.
#[derive(Clone)]
struct Server {
    /// The totals of each digest, in the order of the columns.
    digests: Vec<[u64; COLUMNS.len()]>,
    began: u64,
    calls_without_entry: u64,
    /// The runs of what clients prepared, their time, the time of the rest and its runs.
    prepared: [u64; 4],
    took: Duration,
    at: &'static str,
    version: &'static str,
    /// How many more columns each text names.
    columns: usize,
    sent: Vec<String>,
}

impl Server {
    /// Each digest did as much of every kind of work as its number says.
    fn with(digests: u64) -> Self {
        Self {
            digests: (1..=digests).map(|work| [work; COLUMNS.len()]).collect(),
            began: BEGAN,
            calls_without_entry: 0,
            prepared: [0; 4],
            took: Duration::from_millis(1),
            at: "2020-01-01T06:00:00Z",
            version: "8.4.0",
            columns: 0,
            sent: vec![],
        }
    }

    fn value(digest: &[u64], amount: &str) -> u64 {
        let column = |name| COLUMNS.iter().position(|column| *column == name).map_or(0, |at| digest[at]);
        amount.split('+').map(column).sum()
    }

    fn row(&self, at: usize) -> Rec {
        let mut row = vec![
            ("digest", Value::from(format!("{at:032x}"))),
            ("schema_name", "shop".into()),
            ("first_seen_us", self.began.into()),
            ("observed_at", self.at.into()),
            ("took_us", self.took.as_micros().to_string().into()),
        ];
        row.extend(COLUMNS.iter().zip(self.digests[at]).map(|(column, total)| (*column, total.into())));
        Rec::from_values(row)
    }

    fn overview(&self) -> Rec {
        let sum = |at: usize| self.digests.iter().map(|digest| u128::from(digest[at])).sum::<u128>().to_string();
        let mut row = vec![
            ("statements", Value::from(self.digests.len() as u64)),
            ("calls", self.calls_without_entry.into()),
            ("counted_since_us", (!self.digests.is_empty()).then_some(self.began).into()),
            ("took_us", self.took.as_micros().to_string().into()),
        ];
        row.extend(COLUMNS.iter().enumerate().map(|(at, column)| (*column, sum(at).into())));
        Rec::from_values(row)
    }

    /// The amount of the first digest of each kind that has no place, as the ranks of the query say it.
    fn ranks(&self, sql: &str) -> Rec {
        let kinds = (0..6).map(|kind| {
            let place = |text: &str| text.split_once(',').unwrap().0.parse::<usize>().unwrap();
            let place = place(sql.split_once(&format!("IF(p{kind}=")).unwrap().1);
            let amount = sql.split_once(&format!(" DESC) AS p{kind}")).unwrap().0.rsplit_once("ORDER BY ").unwrap().1;
            let mut amounts: Vec<_> = self.digests.iter().map(|digest| Self::value(digest, amount)).collect();
            amounts.sort_unstable_by(|a, b| b.cmp(a));
            (format!("w{kind}"), Value::from(amounts.get(place - 1).copied()))
        });
        let mut row: Vec<_> = kinds.collect();
        row.push(("took_us".into(), self.took.as_micros().to_string().into()));
        Rec::from_values(row.iter().map(|(name, value)| (name.as_str(), value.clone())).collect())
    }

    /// The texts of these digests. The server answers in the order of its own table.
    fn texts(&self, statement: &Statement) -> Vec<Rec> {
        let [schema, digests @ ..] = statement.parameters.as_slice() else { panic!("the schema comes first") };
        assert_eq!((schema, digests.len()), (&Value::from("shop"), statement.row_limit));
        assert!(statement.sql.contains("DIGEST_TEXT") && !statement.sql.contains("SAMPLE"), "a sample has the values");
        let asked = |at: &usize| digests.contains(&Value::from(format!("{at:032x}")));
        let text = |at: usize| {
            let more = ", `more`".repeat(self.columns);
            let text = format!("SELECT `column_{at}`{more} FROM `orders` WHERE `id` = ?");
            let bytes = text.len() as u64;
            self.row(at).with_fields(&[("sql_text", text.into()), ("source_text_bytes", bytes.into())])
        };
        (0..self.digests.len()).filter(asked).map(text).collect()
    }

    fn list(&self, sql: &str) -> Vec<Rec> {
        let (query, limit) = sql.rsplit_once(" LIMIT ").unwrap();
        let mut chosen: Vec<_> = (0..self.digests.len()).collect();
        let (query, order) =
            query.split_once(" ORDER BY ").map_or((query, None), |(query, order)| (query, Some(order)));
        if let Some((_, condition)) = query.split_once(" AND (") {
            let above = |digest: &[u64]| {
                condition.trim_end_matches(')').split(" OR ").any(|kind| {
                    kind.split_once('>')
                        .is_none_or(|(amount, least)| Self::value(digest, amount) > least.parse().unwrap())
                })
            };
            chosen.retain(|at| above(&self.digests[*at]));
        }
        if let Some(order) = order {
            let amount = order.trim_end_matches(" DESC");
            chosen.sort_by_key(|at| std::cmp::Reverse(Self::value(&self.digests[*at], amount)));
        }
        chosen.into_iter().take(limit.parse().unwrap()).map(|at| self.row(at)).collect()
    }
}

impl QueryRead for Server {
    fn connection_generation(&self) -> Option<u64> {
        None
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, limit: usize) -> Result<Vec<Rec>> {
        assert_eq!(limit, 2);
        self.sent.push(sql.into());
        if sql.contains("statement/com/Execute") {
            assert_eq!(parameters, [], "the server counts these runs for all schemas together");
            return Ok(vec![prepared_runs::row(self.at, self.prepared)]);
        }
        assert_eq!(parameters, [Value::from("shop")], "every other query names the schema once");
        Ok(vec![if sql.contains("AS statements") { self.overview() } else { self.ranks(sql) }])
    }
    async fn explain(&mut self, _: &str) -> Result<Option<Rec>> {
        unreachable!("a read of the digests explains nothing")
    }
    fn queries_left(&self) -> u32 {
        u32::MAX
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        unreachable!("the digests aren't one of InnoDB's lists")
    }
}

struct Read {
    listed: Vec<StatementCounterSample>,
    earlier: Vec<EarlierTotals>,
    all: StatementPopulation,
    unchanged: bool,
    part: Option<SourcePart>,
    memory: Option<EarlierDigests>,
    ranked: bool,
    list: DigestList,
}

fn layout() -> Layout {
    let names = ["SCHEMA_NAME", "DIGEST", "DIGEST_TEXT", "FIRST_SEEN"].into_iter().chain(COLUMNS);
    Layout { columns: names.map(Into::into).collect(), cpu_enabled: false, digest_enabled: true }
}

fn metadata(server: &Server) -> Metadata {
    let mut meta = test_support::metadata();
    meta.connection.at = server.at.into();
    meta.connection.version = server.version.into();
    meta.connection.flavor = Flavor::of_version(server.version);
    meta
}

fn open(server: &mut Server, recipe: Recipe, earlier: Option<&EarlierDigests>) -> DigestRead {
    open_within(&BUDGET, server, recipe, earlier)
}

fn open_within(
    budget: &CollectionBudget,
    server: &mut Server,
    recipe: Recipe,
    earlier: Option<&EarlierDigests>,
) -> DigestRead {
    let meta = metadata(server);
    complete(DigestRead::open(server, recipe, &meta, &layout(), budget, earlier)).unwrap()
}

/// `between` is what happens on the server from the list to the end of the read.
fn read_while(
    server: &mut Server,
    earlier: Option<&EarlierDigests>,
    between: impl FnOnce(&mut Server),
) -> Result<Read> {
    server.sent.clear();
    let layout = layout();
    let mut read = open(server, Recipe::Statements, earlier);
    let sql = layout.counters_query(read.list(), read.row_limit()).unwrap();
    let rows = server.list(&sql);
    read.count(&rows)?;
    let (mut listed, mut before, mut all) = (vec![], vec![], None);
    let half = rows.len() / 2;
    for (rows, last) in [(&rows[..half], false), (&rows[half..], true)] {
        for record in read.records(rows, last, &layout, "shop", culprit_mysql_portable::PROFILE.grammar())? {
            match record {
                MysqlSnapshotRow::StatementCounters(block) => {
                    listed.extend(block.samples);
                    before.extend(block.earlier.into_iter().flatten());
                }
                MysqlSnapshotRow::StatementPopulation(sums) => assert!(all.replace(*sums).is_none()),
                _ => panic!("another record"),
            }
        }
    }
    between(server);
    let connection = metadata(server).connection;
    let closing = complete(read.last_look(server, &layout, &connection)).unwrap();
    let (unchanged, part) = (read.close(&closing), read.part(&closing));
    let ranked = server.sent.iter().any(|sql| sql.contains("ROW_NUMBER"));
    let list = read.list().clone();
    let memory = read.remembered(metadata(server));
    Ok(Read { listed, earlier: before, all: all.unwrap(), unchanged, part, memory, ranked, list })
}

fn read(server: &mut Server, earlier: Option<&EarlierDigests>) -> Read {
    read_while(server, earlier, |_| {}).unwrap()
}

impl Read {
    fn digests(&self) -> Vec<usize> {
        let at = |sample: &StatementCounterSample| usize::from_str_radix(&sample.identity.query_id, 16).unwrap();
        let mut listed: Vec<_> = self.listed.iter().map(at).collect();
        listed.sort_unstable();
        listed
    }
}

#[test]
fn a_schema_with_more_digests_than_places_brings_the_first_ones_of_every_kind_of_work() {
    let mut full = Server::with(PLACES.into());
    let all = read(&mut full, None);
    assert_eq!((all.digests().len(), all.all.statements, all.ranked), (10, 10, false));
    assert_eq!((all.list, all.part, all.unchanged), (DigestList::Every, None, true));

    assert_eq!(places(PLACES), [5, 1, 1, 1, 1, 1]);
    let mut server = Server::with(30);
    // The five shortest ones do the most of another kind, and the last of them only fails.
    for (at, column) in [(0, 0), (1, 2), (2, 3), (3, 5), (4, 6)] {
        server.digests[at][column] = 1_000;
    }
    let chosen = read(&mut server, None);
    assert!(chosen.ranked && matches!(chosen.list, DigestList::Above(_)));
    assert_eq!(chosen.digests(), [0, 1, 2, 3, 4, 25, 26, 27, 28, 29]);
    assert_eq!(chosen.all.statements, 30, "the answer says how many there are");
    assert_eq!(chosen.part, None);
    let sums: Vec<u64> = (0..COLUMNS.len()).map(|at| server.digests.iter().map(|digest| digest[at]).sum()).collect();
    let time = chosen.all.totals.iter().find(|total| total.unit == RuntimeMetricUnit::Picoseconds).unwrap();
    assert_eq!(time.total, MeasurementValue::Real(sums[1] as f64));
    let calls = &chosen.all.totals.iter().find(|total| total.unit == RuntimeMetricUnit::Count).unwrap().total;
    assert_eq!(*calls, MeasurementValue::count(sums[0]));
}

/// The digests whose SQL a read brings, and their texts. `between` happens on the server after it has sent the list.
fn shown(server: &mut Server, between: impl FnOnce(&mut Server)) -> (Vec<usize>, Vec<String>) {
    let (layout, grammar) = (layout(), culprit_mysql_portable::PROFILE.grammar());
    let mut read = open_within(&STANDARD, server, Recipe::Statements, None);
    assert!(read.texts.statement(&layout, "shop").is_none(), "nobody knows yet which digests lead");
    let rows = server.list(&layout.counters_query(read.list(), read.row_limit()).unwrap());
    read.count(&rows).unwrap();
    read.records(&rows, true, &layout, "shop", grammar).unwrap();
    assert!(read.asks_for_texts() && !read.asks_for_texts(), "it asks once");
    between(server);
    let statement = read.texts.statement(&layout, "shop").unwrap();
    let rows = server.texts(&statement);
    read.count(&rows).unwrap();
    let (first, second) = rows.split_at(rows.len() / 2);
    assert!(read.records(first, false, &layout, "shop", grammar).unwrap().is_empty());
    let records = read.records(second, true, &layout, "shop", grammar).unwrap();
    read.texts.end(Ok(()));
    assert!(read.texts.unread().is_none() && !read.asks_for_texts());
    let digests = match records.as_slice() {
        [] => vec![],
        [MysqlSnapshotRow::ShownStatements(digests)] => digests.clone(),
        _ => panic!("one record"),
    };
    let at = |digest: &DigestDefinition| usize::from_str_radix(&digest.identity.query_id, 16).unwrap();
    let text = |digest: &DigestDefinition| digest.sql.whole_text().unwrap().to_owned();
    (digests.iter().map(at).collect(), digests.iter().map(text).collect())
}

/// The counters open the incidents, and the other texts still say which statements those are.
#[test]
fn a_text_that_cannot_be_read_costs_nothing_but_itself() {
    let (layout, grammar) = (layout(), culprit_mysql_portable::PROFILE.grammar());
    let mut server = Server::with(3);
    let mut read = open_within(&STANDARD, &mut server, Recipe::Statements, None);
    let rows = server.list(&layout.counters_query(read.list(), read.row_limit()).unwrap());
    read.count(&rows).unwrap();
    read.records(&rows, true, &layout, "shop", grammar).unwrap();
    assert!(read.asks_for_texts());
    let mut rows = server.texts(&read.texts.statement(&layout, "shop").unwrap());
    let all = rows.len();
    rows[0] = rows[0].with_fields(&[("digest", Value::Null)]);
    let records = read.records(&rows, true, &layout, "shop", grammar).unwrap();
    let [MysqlSnapshotRow::ShownStatements(digests)] = records.as_slice() else { panic!("one record") };
    assert_eq!(digests.len(), all - 1);
    read.texts.end(Ok(()));
    assert!(read.texts.unread().is_some(), "nobody would know that one is missing");
}

#[test]
fn the_digests_that_did_most_bring_their_sql_and_the_first_ones_come_first() {
    let mut server = Server::with(0);
    server.digests = (1..=40).map(|work| [work, work, 0, 0, 0, 0, 0]).collect();
    // It took nearly no time, but it failed.
    server.digests[3][6] = 7;
    let (digests, texts) = shown(&mut server, |_| {});
    assert_eq!(digests, (20..40).rev().chain([3]).collect::<Vec<_>>());
    assert_eq!(texts[0], "SELECT `column_39` FROM `orders` WHERE `id` = ?");
    // A record carries 32 KB of them.
    server.columns = 2_000;
    assert_eq!(shown(&mut server, |_| {}).0, [39, 38]);
}

#[test]
fn a_digest_that_began_anew_after_the_list_gives_its_text_to_no_other_entry() {
    let mut server = Server::with(3);
    assert_eq!(shown(&mut server, |server| server.began += 1_000_000).0, [0; 0]);
}

#[test]
fn a_server_that_worked_longer_than_213_days_still_answers() {
    // Together they pass 64 bits of picoseconds.
    let mut server = Server::with(3);
    server.digests.iter_mut().for_each(|digest| digest[1] = u64::MAX / 2);
    let first = read(&mut server, None);
    assert_eq!(first.digests(), [0, 1, 2]);
    server.at = "2020-01-01T06:05:00Z";
    server.digests[1][1] += 1_000;
    let next = read(&mut server, first.memory.as_ref());
    assert_eq!(next.digests(), [1]);
    assert!(next.all.is_valid() && next.all.since.is_some());
}

#[test]
fn the_next_read_lists_what_has_run_since_and_nothing_after_somebody_emptied_the_table() {
    let mut server = Server::with(5);
    let first = read(&mut server, None);
    assert!(first.earlier.is_empty());
    server.at = "2020-01-01T06:05:00Z";
    server.digests[2][0] += 4;
    let next = read(&mut server, first.memory.as_ref());
    assert_eq!(next.digests(), [2]);
    let [EarlierTotals::Counted { totals, .. }] = next.earlier.as_slice() else {
        panic!("its totals of the read before")
    };
    assert!(totals.iter().any(|total| total.total == MeasurementValue::count(3)));
    assert_eq!(next.all.since.unwrap().unchanged, 4);

    server.began += 1_000_000;
    let emptied = read(&mut server, first.memory.as_ref());
    assert_eq!((emptied.digests().len(), emptied.earlier.len()), (5, 0), "the counters began anew");
    assert!(emptied.all.since.is_none());

    let while_reading = read_while(&mut server, None, |server| server.began += 1_000_000).unwrap();
    assert!(!while_reading.unchanged);
}

#[test]
fn a_server_that_took_long_keeps_its_amounts_until_the_next_full_list() {
    // Two passes for the whole table, one for the ranks and one for the list.
    for (took, long) in [(Duration::from_millis(125), false), (Duration::from_micros(125_001), true)] {
        let mut server = Server::with(30);
        server.took = took;
        let first = read(&mut server, None);
        assert!(first.ranked);
        server.at = "2020-01-01T06:05:00Z";
        // Now more than ten digests are above the amounts of the first read.
        server.digests.iter_mut().skip(15).for_each(|digest| digest.iter_mut().for_each(|total| *total += 100));
        server.took = Duration::from_millis(1);
        let second = read(&mut server, first.memory.as_ref());
        assert_eq!(second.ranked, !long, "{took:?}");
        if !long {
            continue;
        }
        assert!(matches!(second.list, DigestList::AboveEarlier(_)));
        assert_eq!(second.digests(), (20..30).collect::<Vec<_>>(), "the longest ones come first");
        server.at = "2020-01-01T07:59:59Z";
        let third = read(&mut server, second.memory.as_ref());
        assert!(!third.ranked, "a shorter read with the same amounts doesn't make them new");
        server.at = "2020-01-01T08:00:00Z";
        let full = read(&mut server, third.memory.as_ref());
        assert!(full.ranked && matches!(full.list, DigestList::Above(_)));
        server.at = "2020-01-01T08:05:00Z";
        assert!(read(&mut server, full.memory.as_ref()).ranked, "the server is fast again");
        server.began += 1_000_000;
        assert!(read(&mut server, second.memory.as_ref()).ranked, "the amounts are from another time");
    }
}

#[test]
fn a_full_table_says_how_many_calls_it_has_missed_since_the_read_before() {
    let mut server = Server::with(5);
    server.calls_without_entry = 40;
    let calls = |read: &Read| match &read.part {
        Some(SourcePart::FullList { calls, costliest: None }) => (calls.calls, calls.since_read_before),
        other => panic!("{other:?}"),
    };
    // One more of them comes while the read runs. It counts for this read and for the next one.
    let first = read_while(&mut server, None, |server| server.calls_without_entry += 1).unwrap();
    assert_eq!(calls(&first), (41, None));
    server.at = "2020-01-01T06:05:00Z";
    server.digests[0][0] += 1;
    let second = read(&mut server, first.memory.as_ref());
    assert_eq!(calls(&second), (41, Some(1)));
    server.at = "2020-01-01T06:10:00Z";
    server.digests[0][0] += 1;
    let third = read(&mut server, second.memory.as_ref());
    assert_eq!(calls(&third), (41, Some(0)));
    server.calls_without_entry = 3;
    assert_eq!(calls(&read(&mut server, third.memory.as_ref())), (3, None), "a lower number is from another time");
}

/// The numbers of the digests stay whole, so the next read can still be compared with this one.
#[test]
fn a_read_says_how_much_clients_ran_prepared_since_the_read_before() {
    let mut server = Server { prepared: [7, 3_000, 1_000, 40], ..Server::with(5) };
    let without = |part: Option<SourcePart>| match part {
        Some(SourcePart::WithoutPrepared { runs, rest }) => (*runs, rest.map(|rest| *rest)),
        other => panic!("{other:?}"),
    };
    let first = read(&mut server, None);
    assert!(!first.part.as_ref().unwrap().leaves_something_out() && first.unchanged);
    let all = PreparedRuns { runs: 7, time_us: 3_000, other_time_us: 1_000, since: None };
    assert_eq!(without(first.part), (all, None));
    (server.prepared, server.at) = ([9, 3_500, 2_000, 50], "2020-01-01T06:05:00Z");
    server.calls_without_entry = 3;
    let second = read(&mut server, first.memory.as_ref());
    let since = UtcInstant::parse("2020-01-01T06:00:00Z").ok();
    let calls = CallsWithoutEntry { calls: 3, since_read_before: Some(3) };
    let (runs, rest) = without(second.part);
    assert_eq!(runs, PreparedRuns { runs: 2, time_us: 500, other_time_us: 1_000, since });
    assert_eq!(rest, Some(SourcePart::FullList { calls, costliest: None }));
    server.calls_without_entry = 0;
    assert_eq!(read(&mut server, second.memory.as_ref()).part, None, "no client ran any more of them");
    server = Server { version: "9.7.1", ..server };
    assert_eq!(read(&mut server, None).part, None);
    assert!(!server.sent.iter().any(|sql| sql.contains("statement/com/Execute")), "the digests have them");
}

/// MySQL keeps 10,000 statements at most by default. Half of them are listed, and the sums are those of all.
#[test]
fn a_table_of_the_default_size_lacks_nothing_until_a_statement_finds_no_place_in_it() {
    let budget = super::super::ordinary_budget(&CollectionBudget::upper_limits());
    let mut server = Server::with(10_000);
    let meta = metadata(&server);
    let layout = layout();
    let opened = DigestRead::open(&mut server, Recipe::Statements, &meta, &layout, &budget, None);
    let mut read = complete(opened).unwrap();
    assert!(matches!(read.list(), DigestList::Above(_)));
    let rows: Vec<_> = (5_000..10_000).map(|digest| server.row(digest)).collect();
    assert_eq!(read.row_limit() as usize, rows.len());
    read.count(&rows).unwrap();
    let mut closing = complete(layout.overview(&mut server, "shop")).unwrap();
    assert_eq!((closing.statements, read.part(&closing)), (10_000, None));
    closing.calls_without_entry = 1;
    let calls = CallsWithoutEntry { calls: 1, since_read_before: None };
    assert_eq!(read.part(&closing), Some(SourcePart::FullList { calls, costliest: None }));
}

#[test]
fn a_server_that_cannot_rank_lists_the_longest_ones_and_says_that_it_is_a_part() {
    let mut server = Server::with(12);
    server.version = "5.7.44";
    server.digests[0][0] = 1_000;
    let part = SourcePart::Costliest(CostliestPart { read: 10, of: 12 });
    let old = read(&mut server, None);
    assert!(!old.ranked && old.list == DigestList::Longest);
    assert_eq!(old.digests(), (2..12).collect::<Vec<_>>());
    assert_eq!((old.part, old.all.statements), (Some(part.clone()), 12));
    server.calls_without_entry = 1;
    let calls = CallsWithoutEntry { calls: 1, since_read_before: None };
    let costliest = Some(CostliestPart { read: 10, of: 12 });
    assert_eq!(read(&mut server, None).part, Some(SourcePart::FullList { calls, costliest }));
}

#[test]
fn definitions_come_from_the_same_choice_and_nobody_remembers_them() {
    let mut server = Server::with(5);
    let mut read = open(&mut server, Recipe::Definitions, None);
    assert!(matches!(read.list(), DigestList::Above(_)));
    assert_eq!(read.row_limit(), 4, "one record has one text");
    read.count(&[server.row(1), server.row(2), server.row(3), server.row(4)]).unwrap();
    let closing = complete(layout().overview(&mut server, "shop")).unwrap();
    assert_eq!(read.part(&closing), Some(SourcePart::Costliest(CostliestPart { read: 4, of: 5 })));
    assert!(read.remembered(metadata(&server)).is_none());
}

#[test]
fn a_digest_that_comes_in_between_ends_a_read_that_had_room_for_all() {
    let mut server = Server::with(PLACES.into());
    let mut read = open(&mut server, Recipe::Statements, None);
    server.digests.push([1; COLUMNS.len()]);
    let rows = server.list(&layout().counters_query(read.list(), read.row_limit()).unwrap());
    assert_eq!(CollectionStop::from_error(&read.count(&rows).unwrap_err()), CollectionStop::RowLimit);
}

#[test]
fn another_server_or_database_shares_no_counters_with_the_read_before() {
    let mut server = Server::with(5);
    let first = read(&mut server, None).memory.unwrap();
    let same = |change: &dyn Fn(&mut Metadata)| {
        let mut meta = first.metadata.clone();
        change(&mut meta);
        first.metadata.same_counters(&meta)
    };
    assert!(same(&|meta| {
        meta.connection.connection_id += 1;
        meta.connection.at = "2020-01-01T06:05:00Z".into();
        meta.connection.login = "other@%".into();
        meta.connection.read_only = true;
        meta.started_second = None;
    }));
    let others: [&dyn Fn(&mut Metadata); 7] = [
        &|meta| meta.started_second = Some(2),
        &|meta| meta.connection.server_id += 1,
        &|meta| meta.connection.server_name = "other".into(),
        &|meta| meta.connection.database_name = "archive".into(),
        &|meta| {
            meta.connection.database = DatabaseIdentity::server(crate::ID, "shop", "other.invalid", 3306, None);
        },
        &|meta| meta.connection.version = "8.4.1".into(),
        &|meta| meta.connection.performance_schema = false,
    ];
    for (at, other) in others.into_iter().enumerate() {
        assert!(!same(other), "{at}");
    }
    server.at = "2020-01-01T06:05:00Z";
    assert!(read(&mut server, Some(&first)).all.since.is_some());
    let mut elsewhere = first;
    elsewhere.metadata.connection.server_id += 1;
    let next = read(&mut server, Some(&elsewhere));
    assert_eq!((next.digests().len(), next.all.since), (5, None), "it lists all of them and compares none");
}
