//! A server counts a statement of which nobody has read the text. Its hash says that it isn't one of the others.
use super::*;
use crate::query_ranking::{
    rank_statements,
    tests::{OneQueryPerStatement, known_by_its_hash},
};
use culprit_model::{
    NativeQueryIdentity, TelemetryInterval,
    workload::{
        family::{RecordedInterval, RecordedPeriod, RecordedQuery, RecordedWork, UndescribedQuery},
        heavy::HeavyStatement,
        share::RankedStatements,
    },
};
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

const FIRST: i64 = 500_000;
const NOTHING: [String; 0] = [];
const TEXT: Option<&str> = Some("SELECT total FROM invoices");

/// How many minutes a statement ran in an hour. The text is `None` if nobody has read it.
type Ran<'a> = (&'a NativeQueryIdentity, Option<&'a str>, f64);

fn minutes(minutes: f64) -> RecordedWork {
    RecordedWork { calls: 10.0, elapsed_ms: Some(minutes * 60_000.0), ..RecordedWork::nothing() }
}

/// The report of the hour, and the queries of the incidents that it opens.
fn read(pages: &mut Vec<HourPage>, hour: i64, ran: &[Ran<'_>]) -> (RankedStatements, Vec<String>) {
    let hour = UtcHour(FIRST + hour);
    let [from, until] = [hour, UtcHour(hour.0 + 1)].map(|hour| hour.start().unwrap());
    let interval =
        TelemetryInterval { native_id: hour.0.to_string(), from: from.to_string(), until: until.to_string() };
    let mut whole = RecordedWork::nothing();
    ran.iter().for_each(|(_, _, time)| whole.add(&minutes(*time)));
    let nothing = BTreeMap::new();
    let queries = ran.iter().filter(|(_, text, _)| text.is_some()).map(|&(query, text, time)| RecordedQuery {
        query,
        context: &nothing,
        text,
        plans: vec![],
        work: minutes(time),
    });
    let undescribed = ran.iter().filter(|(_, text, _)| text.is_none()).map(|&(query, _, time)| UndescribedQuery {
        query: (!query.qualifiers.is_empty()).then_some(query),
        work: minutes(time),
        is_nested: false,
    });
    let recorded = RecordedInterval {
        whole: RecordedPeriod::one(interval, whole),
        queries: queries.collect(),
        undescribed: undescribed.collect(),
        unlisted: None,
    };
    let mut found = rank_statements(&OneQueryPerStatement, recorded);
    let read = ReadInterval {
        scope: "database-1".into(),
        source: "history".into(),
        query_ids: QueryIdGeneration::InTarget,
        recording: IntervalRecording::Throughout,
        read_at: until.clone(),
        input: Digest::sha256(until.as_str().as_bytes()),
    };
    let mut page = page_of(read, &found.ranked, found.without_text.as_ref()).unwrap().unwrap();
    let earlier = read_earlier(&Saved(pages.clone(), vec![]), ["database-1"], hour).unwrap();
    let said = compare(&mut found.ranked, &mut page, &earlier).unwrap();
    assert!(found.ranked.is_valid() && page.is_valid());
    pages.push(page);
    let opens = |heavy: &&HeavyStatement| heavy.work.iter().any(|work| work.is_unusual);
    let queries = said.heavy.iter().filter(opens).flat_map(|heavy| &heavy.queries);
    (found.ranked, queries.map(|query| query.query_id.clone()).collect())
}

/// The queries of the incidents that the hour after some usual ones opens.
fn opened(hours: i64, usual: &[Ran<'_>], then: &[Ran<'_>]) -> Vec<String> {
    let mut pages = Vec::new();
    for hour in 0..hours {
        assert_eq!(read(&mut pages, hour, usual).1, NOTHING, "a usual hour is no incident");
    }
    read(&mut pages, hours, then).1
}

/// The one without a text did more than twice as much as the others, so if it could be one of them, nobody could say that
/// one of them has grown.
#[test]
fn a_statement_that_grows_opens_its_incident_beside_a_larger_one_without_a_text() {
    let [grows, steady, large] = ["grows", "steady", "large"].map(known_by_its_hash);
    let ran = |large, time| [(&grows, TEXT, time), (&steady, TEXT, 2.0), (large, None, 10.0)];
    assert_eq!(opened(4, &ran(&large, 3.0), &ran(&large, 9.0)), ["grows"]);

    // Without a hash, or with the one of the statement that grows, it can be its own work of the hours before.
    let nameless = NativeQueryIdentity { query_id: "nameless".into(), qualifiers: BTreeMap::new() };
    for unknown in [&nameless, &grows] {
        assert_eq!(opened(4, &ran(unknown, 3.0), &ran(unknown, 9.0)), NOTHING);
    }
}

/// An hour that doesn't list a statement says what one that isn't listed did at most.
#[test]
fn a_statement_that_was_not_there_before_can_not_be_the_one_without_a_text() {
    let [new, steady, large] = ["new", "steady", "large"].map(known_by_its_hash);
    let usual = [(&steady, TEXT, 2.0), (&large, None, 10.0)];
    let then = [(&new, TEXT, 9.0), (&steady, TEXT, 2.0), (&large, None, 10.0)];
    assert_eq!(opened(24, &usual, &then), ["new"]);
}

#[test]
fn a_text_that_is_read_later_does_not_make_a_statement_new() {
    let [large, steady] = ["large", "steady"].map(known_by_its_hash);
    let without = [(&large, None, 10.0), (&steady, TEXT, 2.0)];
    let with = [(&large, TEXT, 10.0), (&steady, TEXT, 2.0)];
    assert_eq!(opened(4, &without, &with), NOTHING, "it had as much before");
    let grown = [(&large, TEXT, 25.0), (&steady, TEXT, 2.0)];
    assert_eq!(opened(4, &without, &grown), ["large"]);
}

#[test]
fn a_report_only_says_how_much_the_ones_without_a_text_did() {
    let [large, steady] = ["large", "steady"].map(known_by_its_hash);
    let mut pages = Vec::new();
    let (ranked, _) = read(&mut pages, 0, &[(&large, None, 10.0), (&steady, TEXT, 2.0)]);
    let told = serde_json::to_string(&ranked).unwrap();
    assert!(told.contains("steady") && !told.contains("large"), "{told}");
    assert_eq!(ranked.omitted.unwrap().work, minutes(10.0));
    let id = StatementId::HashOnly { hash: "large".into(), schema: None };
    assert!(pages[0].statements().contains_key(&id));
}
