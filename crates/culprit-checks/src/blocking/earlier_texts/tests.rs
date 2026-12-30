use super::*;
use crate::blocking::{
    made_up_engine::{ENGINE, Point, capture, focus_on, index, receipt, request, session_owner, text_of, waits_on},
    taking_part, watched,
};
use culprit_model::{
    NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    SourcePartition,
    activity::{ActivityBlockingFocusResult, ChainMember},
};
use std::collections::BTreeMap;

const READ_AT: &str = "2026-11-13T10:00:00Z";
const AT: &str = "2026-11-13T11:00:00.1Z";

/// A request that the poll names, but whose text it doesn't read.
fn runs(id: &str, statement: &str, hash: Option<&str>) -> Point {
    let mut row: Point = request(id);
    row.statement_identity = Some(NativeIdentity::new(statement));
    row.query_hash = hash.map(str::to_owned);
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    row
}

fn answered(row: &Point, text: DefinitionPayload) -> ChainAnswer {
    ChainAnswer { statement: text, ..ChainAnswer::about(&ChainMember::of(row)) }
}

fn sql(text: &str) -> DefinitionPayload {
    DefinitionPayload::from_redacted_text(text.into())
}

/// The texts that a read brought back of these requests.
fn read(texts: &[(&Point, &str)]) -> ActivityBlockingFocusResult<Point> {
    let rows: Vec<_> = texts.iter().map(|(row, _)| (*row).clone()).collect();
    let mut result = focus_on(&rows[0]);
    result.chain.answers = texts.iter().map(|(row, text)| answered(row, sql(text))).collect();
    result
}

fn poll<T>(rows: &[Point], look: impl FnOnce(SeenAt<'_, '_, Point>) -> T) -> T {
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts: BTreeMap<_, _> = rows.iter().zip(&receipts).map(|(row, one)| (row.key.clone(), one)).collect();
    let index = index(rows);
    let seen = SeenAt::new(&index, &receipts, AT, true);
    look(seen)
}

fn watch() -> PollWatch {
    let scope = receipt(&request("1")).source_scope_id;
    watched(None, (&SourcePartition::Target, &scope), &UtcInstant::parse(AT).unwrap(), true)
}

fn chain_read<'f>(
    result: &'f ActivityBlockingFocusResult<Point>,
    capture: &'f DiagnosticCaptureRef,
) -> ChainRead<'f, Point> {
    result.read(Vec::new(), READ_AT, capture)
}

/// Session 60 waits for session 51.
fn chain(waiter: Point, head: Point) -> Vec<Point> {
    let mut waiter = waiter;
    waits_on(&mut waiter, vec![session_owner(&head)]);
    vec![waiter, head]
}

#[test]
fn a_text_of_an_earlier_read_belongs_only_to_the_same_name_with_the_same_hash() {
    let before = runs("7", "handle:1", Some("AB"));
    let (result, capture) = (read(&[(&before, "UPDATE orders")]), capture("earlier"));
    let earlier = || chain_read(&result, &capture);
    let shown = |row: Point| {
        let rows = chain(row, runs("51", "other", Some("CD")));
        poll(&rows, |seen| taking_part(&seen.with_earlier(Some(earlier())), &rows[0].key, None, &ENGINE).unwrap())
    };
    let taken = shown(runs("60", "handle:1", Some("AB")));
    let statement = taken.get("60").unwrap().statements[0].statement();
    assert_eq!(text_of(&statement.sql), Some("UPDATE orders"));
    assert_eq!(statement.text_from, Some(DerivedEarlierText { read_at: READ_AT.into(), capture: capture.clone() }));
    assert_eq!(taken.answered_in().collect::<Vec<_>>(), [&capture]);
    let said = about_earlier_texts(&taken).unwrap().render();
    assert!(said.contains("the same name and the same hash"), "{said}");
    for (name, hash) in [("handle:1", Some("EF")), ("handle:1", None), ("handle:2", Some("AB"))] {
        let taken = shown(runs("60", name, hash));
        assert!(!taken.get("60").unwrap().statements[0].statement().sql.is_available(), "{name} {hash:?}");
        assert!(taken.answered_in().next().is_none() && about_earlier_texts(&taken).is_none());
    }
}

#[test]
fn the_read_of_the_incident_itself_counts_more_than_an_earlier_one() {
    let row = runs("60", "handle:1", Some("AB"));
    let rows = chain(row.clone(), runs("51", "other", Some("CD")));
    let (before, capture) = (read(&[(&row, "earlier")]), capture("earlier"));
    let earlier = || chain_read(&before, &capture);
    let mut own = read(&[(&rows[0], "its own")]);
    for (answer, expected) in [
        (sql("its own"), "its own"),
        (DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing }, "earlier"),
    ] {
        own.chain.answers = vec![answered(&rows[0], answer)];
        let reads = [chain_read(&own, &capture)];
        let taken = poll(&rows, |seen| {
            taking_part(&seen.with_answers(&reads).with_earlier(Some(earlier())), &rows[0].key, None, &ENGINE).unwrap()
        });
        let statement = taken.get("60").unwrap().statements[0].statement();
        assert_eq!(text_of(&statement.sql), Some(expected));
        assert_eq!(statement.text_from.is_some(), expected == "earlier");
    }
}

#[test]
fn a_new_incident_gets_the_read_that_has_most_of_its_texts() {
    let (waiter, head) = (runs("60", "handle:1", Some("AB")), runs("51", "handle:2", Some("CD")));
    let mut watch = watch();
    let mut remember = |id: &str, texts: &[(&Point, &str)]| {
        let capture = capture(id);
        remember_texts(&chain_read(&read(texts), &capture), &mut watch).unwrap();
    };
    remember("both", &[(&waiter, "UPDATE orders"), (&head, "DELETE orders")]);
    remember("neither", &[(&runs("9", "handle:3", Some("EF")), "SELECT 1")]);
    assert!(watch.is_valid());
    let known = |rows: &[Point]| {
        poll(rows, |seen| earlier_texts(&watch, &seen, &rows[0].key, None).unwrap()).map(|read| read.capture)
    };
    assert_eq!(known(&chain(waiter.clone(), head)), Some(capture("both")));
    let changed = chain(runs("60", "handle:1", Some("99")), runs("51", "handle:4", Some("AB")));
    assert_eq!(known(&changed), None, "neither of them ran before");
}

#[test]
fn nobody_asks_again_for_texts_that_were_all_read_a_moment_ago() {
    let (waiter, head) = (runs("60", "handle:1", Some("AB")), runs("51", "handle:2", Some("CD")));
    let has_every_text = |rows: &[Point], texts: &[(&Point, &str)], read_at: &str| {
        let (result, capture, mut watch) = (read(texts), capture("earlier"), watch());
        remember_texts(&result.read(Vec::new(), read_at, &capture), &mut watch).unwrap();
        poll(rows, |seen| earlier_texts(&watch, &seen, &rows[0].key, None).unwrap()).unwrap().has_every_text
    };
    let both = [(&waiter, "UPDATE orders"), (&head, "DELETE orders")];
    let rows = chain(waiter.clone(), head.clone());
    let (a_moment_ago, too_long_ago) = ("2026-11-13T10:59:01Z", "2026-11-13T10:59:00Z");
    assert!(has_every_text(&rows, &both, a_moment_ago));
    assert!(!has_every_text(&rows, &both, too_long_ago), "somebody can have changed the procedure since");
    assert!(!has_every_text(&rows, &both[..1], a_moment_ago), "one text is missing");
    let unnamed = chain(waiter.clone(), runs("51", "handle:2", None));
    assert!(!has_every_text(&unnamed, &both, a_moment_ago), "without a hash, it can be another statement");
}

#[test]
fn nothing_is_remembered_without_a_text_or_after_the_server_started_again() {
    let row = runs("60", "handle:1", Some("AB"));
    let (capture, mut other) = (capture("earlier"), watch());
    let mut nothing = read(&[(&row, "")]);
    nothing.chain.answers =
        vec![answered(&row, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing })];
    let mut watch = watch();
    remember_texts(&chain_read(&nothing, &capture), &mut watch).unwrap();
    assert!(watch.texts.is_empty());
    other.scope_id = "0".repeat(64);
    let result = read(&[(&row, "UPDATE orders")]);
    remember_texts(&chain_read(&result, &capture), &mut other).unwrap();
    assert!(other.texts.is_empty());
}

#[test]
fn a_read_is_remembered_for_one_day() {
    let (result, capture) = (read(&[(&runs("60", "handle:1", Some("AB")), "UPDATE orders")]), capture("earlier"));
    let mut watch = watch();
    remember_texts(&chain_read(&result, &capture), &mut watch).unwrap();
    let after = |at: &str| {
        watched(Some(&watch), (&SourcePartition::Target, &watch.scope_id), &UtcInstant::parse(at).unwrap(), true)
            .texts
            .len()
    };
    assert_eq!((after("2026-11-14T10:00:30Z"), after("2026-11-14T11:00:00Z")), (1, 0));
    let restarted =
        watched(Some(&watch), (&SourcePartition::Target, &"0".repeat(64)), &UtcInstant::parse(AT).unwrap(), true);
    assert!(restarted.texts.is_empty(), "the server gives the same names to other statements now");
}
