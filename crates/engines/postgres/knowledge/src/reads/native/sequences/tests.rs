use super::*;
use crate::fixtures::statement_rows::fields;
use culprit_model::{
    ErrorCode,
    error::{DatabaseCode, DatabaseFailure},
};

const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}
const LIMITS: ListLimits = ListLimits {
    statement: ms(3_000),
    read: ms(15_000),
    statements: 109,
    part: crate::reads::paged::PART,
    rows: 100_000,
    slow_statement: SlowStatement::EndsTheList,
};

fn refusal(code: &str) -> Error {
    Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, DatabaseCode::sql_state(code))
}

/// The number of each sequence with its value, if the read has one.
type Found = Vec<(i64, Option<i64>)>;

/// A server that keeps the lock of each sequence until the statement ends, as PostgreSQL 14 to 17 do.
struct Server {
    version: u32,
    sequences: i64,
    /// These have only so many numbers left. All others have most of theirs.
    few_left: Vec<(i64, i64)>,
    /// How many locks it can hold, and how many of them other sessions have.
    places: u64,
    taken: u64,
    /// These are locked by somebody else, and these are dropped after the list was read.
    locked: Vec<i64>,
    dropped: Vec<i64>,
    /// How long a statement takes.
    each: Duration,
    /// How many sequences each step asked for.
    steps: Vec<usize>,
    /// What the other sessions have once so many steps were sent, before the next one begins.
    rush: Vec<(usize, u64)>,
    /// The same, but they take it between the first look of a step and its locks.
    late_rush: Option<(usize, u64)>,
}

impl Server {
    fn with(sequences: i64) -> Self {
        Self {
            version: 170_000,
            sequences,
            few_left: vec![],
            places: 6_400,
            taken: 0,
            locked: vec![],
            dropped: vec![],
            each: ms(1),
            steps: vec![],
            rush: vec![],
            late_rush: None,
        }
    }

    fn answer(&mut self, statement: &PageStatement) -> Result<Vec<Row>> {
        let Some(ArrayParameter::Signed(asked)) = &statement.parameter else {
            let all = self.sequences.to_string();
            let free = self.places.saturating_sub(self.taken).to_string();
            let free = (!lets_go_at_once(self.version)).then_some(free.as_str());
            let shows = if self.places <= MAX_POSSIBLE_LOCKS { "true" } else { "false" };
            let row = |oid: i64| {
                let (oid, name) = (oid.to_string(), format!("public.s{oid}"));
                fields(&[
                    ("sequence_oid", Some(oid.as_str())),
                    ("database_oid", Some("16384")),
                    ("name", Some(name.as_str())),
                    ("table_name", None),
                    ("step", Some("1")),
                    ("min_value", Some("1")),
                    ("max_value", Some("2147483647")),
                    ("cycle", Some("f")),
                    ("all_rows", Some(all.as_str())),
                    ("free_places", free),
                    ("shows_locks", Some(shows)),
                ])
            };
            return Ok((1..=self.sequences).take(statement.limit).map(row).collect());
        };
        if statement.sql == holders_sql(self.version) {
            let held = asked.iter().filter(|oid| self.locked.contains(oid));
            return Ok(held.map(|oid| fields(&[("sequence_oid", Some(oid.to_string().as_str()))])).collect());
        }
        self.steps.push(asked.len());
        let before = self.steps.len() - 1;
        if let Some((_, taken)) = self.rush.iter().rfind(|(steps, _)| *steps <= before) {
            self.taken = *taken;
        }
        let free = (!lets_go_at_once(self.version)).then(|| self.places.saturating_sub(self.taken));
        let too_large = free.is_some_and(|free| free.div_ceil(PLACES_FOR_ONE) < asked.len() as u64);
        if let Some((_, taken)) = self.late_rush.filter(|(steps, _)| *steps == before) {
            self.taken = taken;
        }
        if !too_large && asked.iter().any(|oid| self.locked.contains(oid)) {
            return Err(refusal("55P03"));
        }
        if !lets_go_at_once(self.version) && !too_large && self.taken + asked.len() as u64 > self.places {
            return Err(refusal("53200"));
        }
        let free = free.map(|free| free.to_string());
        let value = |oid: &i64| match self.few_left.iter().find(|(few, _)| few == oid) {
            Some((_, left)) => i64::from(i32::MAX) - left,
            None => oid * 10,
        };
        let row = |oid: &i64| {
            fields(&[
                ("sequence_oid", Some(oid.to_string().as_str())),
                ("current_value", (!too_large).then(|| value(oid).to_string()).as_deref()),
                ("free_places", free.as_deref()),
            ])
        };
        Ok(asked.iter().filter(|oid| !self.dropped.contains(oid)).map(row).collect())
    }

    /// What it found, and what the list lacks.
    fn read(&mut self, limits: ListLimits) -> Result<(Found, Option<SourcePart>)> {
        let (mut read, mut now) = (SequenceRead::new(self.version, limits), ms(0));
        while let Some(statement) = read.statement() {
            now += statement.pause + self.each;
            let took = Took { statement: self.each, read: now };
            match self.answer(&statement) {
                Ok(rows) => {
                    assert!(rows.len() <= statement.limit);
                    read.rows(&rows, true)?;
                    read.complete(took);
                }
                Err(error) if read.refused(&error, took) => {}
                Err(error) => return Err(error),
            }
        }
        assert!(now <= limits.read, "it ended after {now:?}");
        let mut found: Vec<_> = read
            .sequences()?
            .iter()
            .map(|sequence| {
                let value = sequence.catalog.properties.get("current_value").map(|value| value.parse().unwrap());
                (sequence.catalog.identity.id.parse().unwrap(), value)
            })
            .collect();
        found.sort_unstable();
        Ok((found, read.part()))
    }
}

fn values(sequences: &[(i64, Option<i64>)]) -> usize {
    sequences.iter().filter(|(oid, value)| *value == Some(oid * 10)).count()
}

fn unread(part: Option<SourcePart>) -> (u32, u32, u32) {
    match part {
        None => (0, 0, 0),
        Some(SourcePart::WithoutValue(UnreadValues { column, locked, no_room, too_many })) => {
            assert_eq!(column, "last_value");
            (locked, no_room, too_many)
        }
        other => panic!("{other:?}"),
    }
}

/// The table of the locks belongs to all sessions, so a step leaves nearly all of it to them.
#[test]
fn a_step_takes_a_twentieth_of_the_places_that_are_free() {
    for (places, taken, step) in
        [(6_400, 0, 320), (6_400, 5_000, 70), (1_280, 0, 64), (6_400, 6_390, 1), (320_000, 0, 500), (900_000, 0, 500)]
    {
        let mut server = Server { places, taken, ..Server::with(100) };
        let (found, part) = server.read(LIMITS).unwrap();
        assert_eq!((values(&found), unread(part)), (100, (0, 0, 0)));
        assert_eq!(server.steps.iter().max(), Some(&step.min(100)), "{taken} of {places} places are taken");
        assert!(step as u64 * PLACES_FOR_ONE <= places - taken || step == 1);
    }
    let mut server = Server::with(20_000);
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((values(&found), unread(part), server.steps.len()), (20_000, (0, 0, 0), 63));
    // It has one lock at a time, so only the time of a statement counts.
    let mut server = Server { version: 180_000, taken: 6_400, ..Server::with(20_000) };
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((values(&found), unread(part), server.steps.len()), (20_000, (0, 0, 0), 40));
}

#[test]
fn without_a_free_place_the_sequences_come_without_their_values() {
    let mut server = Server { taken: 6_400, ..Server::with(9) };
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((found.len(), values(&found), unread(part)), (9, 0, (0, 9, 0)));
    assert!(server.steps.is_empty(), "it asks for none");
}

/// Between two steps the other sessions take most of the places, and later let go of them again. A step that has become
/// too large takes none of what is left, and tells no value either.
#[test]
fn each_step_fits_into_the_places_that_are_free_when_it_begins() {
    let mut server = Server { rush: vec![(1, 6_000), (3, 0)], ..Server::with(1_000) };
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((found.len(), values(&found), unread(part)), (1_000, 1_000, (0, 0, 0)));
    assert_eq!(server.steps, [320, 320, 20, 20, 320, 320]);
    // Nobody lets go of them.
    let mut server = Server { rush: vec![(1, 6_400)], ..Server::with(1_000) };
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((found.len(), values(&found), unread(part)), (1_000, 320, (0, 680, 0)));
    assert_eq!(server.steps, [320, 320]);
}

/// Somebody else needs the last places more than this read does.
#[test]
fn a_server_that_runs_out_of_places_isnt_asked_again() {
    let mut server = Server { late_rush: Some((2, 6_300)), ..Server::with(1_000) };
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((found.len(), values(&found), unread(part)), (1_000, 640, (0, 360, 0)));
    assert_eq!(server.steps, [320, 320, 320]);
}

#[test]
fn a_locked_sequence_costs_only_its_own_value() {
    for version in [140_000, 180_000] {
        let mut server = Server { version, locked: vec![7, 700], ..Server::with(1_000) };
        let (found, part) = server.read(LIMITS).unwrap();
        assert_eq!((found.len(), values(&found), unread(part)), (1_000, 998, (2, 0, 0)));
        assert!(found.contains(&(7, None)) && found.contains(&(700, None)), "the report still has them");
    }
    // This server has too many places to be asked who has locked what.
    let mut server = Server { places: 900_000, locked: vec![7], ..Server::with(1_000) };
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((found.len(), values(&found), unread(part)), (1_000, 500, (0, 0, 500)));
}

#[test]
fn a_sequence_that_was_dropped_meanwhile_is_left_out() {
    let mut server = Server { dropped: vec![3], ..Server::with(5) };
    let (found, part) = server.read(LIMITS).unwrap();
    assert_eq!((found.len(), values(&found), unread(part)), (4, 4, (0, 0, 0)));
    let took = Took { statement: ms(1), read: ms(1) };
    let mut read = SequenceRead::new(170_000, LIMITS);
    let list = server.answer(&read.statement().unwrap()).unwrap();
    read.rows(&list, true).unwrap();
    read.complete(took);
    // The server found it, and it was gone when the statement got its lock.
    assert!(read.refused(&refusal("XX000"), took) && read.refused(&refusal("XX000"), took));
    assert!(!read.refused(&refusal("XX000"), took), "a server that always says this has another fault");
}

#[test]
fn an_error_that_ends_the_session_ends_the_read() {
    let took = Took { statement: ms(1), read: ms(1) };
    let mut read = SequenceRead::new(170_000, LIMITS);
    assert!(!read.refused(&refusal("55P03"), took), "without the list there is nothing to go on with");
    let list = Server::with(5).answer(&read.statement().unwrap()).unwrap();
    read.rows(&list, true).unwrap();
    read.complete(took);
    for code in ["57014", "57P01", "08006"] {
        assert!(!read.refused(&refusal(code), took), "{code}");
    }
}

/// Those that used the most of their numbers come first, so a sequence that is about to run out has its value.
#[test]
fn a_slow_server_leaves_out_the_values_of_those_that_used_the_fewest_of_their_numbers() {
    let mut server = Server { each: ms(1_500), ..Server::with(5_000) };
    let (found, part) = server.read(LIMITS).unwrap();
    let known = values(&found);
    assert!(known > 0 && known < 5_000 && found.len() == 5_000, "{known}");
    assert_eq!(unread(part), (0, 0, 5_000 - known as u32));
    assert!(found[..known].iter().all(|(_, value)| value.is_some()));
    for version in [140_000, 180_000] {
        let sql = list_sql(version, 5);
        let range = "nullif(listed.max_value::numeric - listed.min_value::numeric, 0)";
        assert!(sql.contains(&format!("ORDER BY listed.used / {range} DESC, listed.sequence_oid")), "{sql}");
    }
}

#[test]
fn a_list_with_more_sequences_than_a_capture_holds_says_how_many_there_are() {
    let mut server = Server::with(12);
    let (found, part) = server.read(ListLimits { rows: 5, ..LIMITS }).unwrap();
    assert_eq!((found.len(), part), (5, Some(SourcePart::Chosen { of: 12, by: ChosenBy::ClosestToEnd })));
}

/// A read that can't look at all of them says how it chose.
#[test]
fn a_server_with_more_sequences_than_one_read_looks_at_shows_those_that_were_used_the_most() {
    for (all, by) in [(LOOKED_AT, ChosenBy::ClosestToEnd), (LOOKED_AT + 1, ChosenBy::MostUsed)] {
        let mut server = Server::with(all as i64);
        let (found, part) = server.read(ListLimits { rows: 5, ..LIMITS }).unwrap();
        assert_eq!((found.len(), part), (5, Some(SourcePart::Chosen { of: all as u64, by })));
    }
}

/// All of them have as many numbers, so only their values show which ones are nearly used up. Those come last in the list,
/// far behind the places of the answer.
#[test]
fn an_answer_without_room_for_all_keeps_the_sequences_that_come_closest_to_their_end() {
    let of = |rows, server: &mut Server| {
        let (found, part) = server.read(ListLimits { rows, ..LIMITS }).unwrap();
        assert_eq!(part, Some(SourcePart::Chosen { of: 2_000, by: ChosenBy::ClosestToEnd }));
        found.into_iter().map(|(oid, _)| oid).collect::<Vec<_>>()
    };
    let few_left = vec![(1_990, 700), (1_991, 0), (1_992, 9_000), (1_993, 1_000_000)];
    let mut server = Server { few_left: few_left.clone(), ..Server::with(2_000) };
    assert_eq!(of(2, &mut server), [1_990, 1_991]);
    assert_eq!(of(4, &mut server), [1_990, 1_991, 1_992, 1_993]);
    // Then come those that nobody could read, because they can be close to their end too.
    let mut server = Server { few_left, locked: vec![7, 8], ..Server::with(2_000) };
    assert_eq!(of(6, &mut server), [7, 8, 1_990, 1_991, 1_992, 1_993]);
    // Of the others, the last one has used the most.
    assert_eq!(of(7, &mut server), [7, 8, 1_990, 1_991, 1_992, 1_993, 2_000]);
    for (rows, listed) in [(500, 10_000), (9_999, 10_000), (100_000, 100_001)] {
        assert!(statements(170_000, rows)[0].ends_with(&format!(" LIMIT {listed}")), "{rows}");
    }
}

#[test]
fn only_the_steps_lock_a_sequence_and_none_waits_long() {
    for version in [140_000, 150_000, 160_000, 170_000, 180_000] {
        let [list, step, holders] = statements(version, 5);
        for sql in [&list, &holders] {
            assert!(!sql.contains("last_value") && !sql.contains("pg_sequences"), "{sql}");
        }
        let function = if version < 180_000 { "pg_sequence_last_value(" } else { "pg_get_sequence_data(" };
        let limit = step.find("set_config('lock_timeout','100ms',true)").unwrap();
        // The arguments of CASE are looked at from left to right, so the limit holds before the first lock.
        assert!(
            step.contains(function) && step.find("THEN pg_catalog.pg_sequence_last_value").is_none_or(|at| limit < at)
        );
        assert!(step.contains("= ANY ($1::bigint[]::oid[])"), "never all of them: {step}");
        let counts = step.find("FROM pg_catalog.pg_locks WHERE NOT fastpath");
        let compares = step.find("(room.free+20-1)/20>=pg_catalog.cardinality($1::bigint[]) THEN");
        assert_eq!((counts.is_some(), compares.is_some()), (version < 180_000, version < 180_000), "{step}");
        assert!(counts <= compares && compares <= step.find("pg_sequence_last_value("), "{step}");
    }
}

#[tokio::test]
async fn a_scan_reads_the_same_steps() {
    struct Client(Server);
    #[async_trait::async_trait]
    impl QueryRead for Client {
        async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
            self.0.answer(&PageStatement { sql: sql.into(), limit, parameter: None, pause: Duration::ZERO })
        }
        async fn query_array_rows(&mut self, sql: &str, these: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
            self.0.answer(&PageStatement { sql: sql.into(), limit, parameter: Some(these), pause: Duration::ZERO })
        }
    }
    let mut client = Client(Server { locked: vec![7], ..Server::with(1_000) });
    let (found, part) = read(&mut client, 170_000, OF_A_SCAN).await.unwrap();
    assert_eq!((found.len(), unread(part), client.0.steps[0]), (1_000, (1, 0, 0), 320));
}
