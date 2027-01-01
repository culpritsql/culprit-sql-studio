use super::{super::tests::*, *};
use culprit_model::{
    NativeIdentity, NativeQueryIdentity, WaitClass,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{FamilyBasis, FamilyMember, RecordedPeriod, StatementFamily, StatementId, UnreadWork, WorkExtent},
        share::OmittedStatements,
    },
};
use culprit_protocol::PartlyRecorded;

fn work(elapsed_ms: f64, lock_ms: f64) -> RecordedWork {
    let waits = RecordedWaits { known_ms: [(WaitClass::Lock, lock_ms)].into(), unassigned_ms: 0.0 };
    let totals = RecordedTotals { waits: Some(waits), rows: None, ..RecordedTotals::nothing() };
    RecordedWork { calls: 10.0, elapsed_ms: Some(elapsed_ms), totals, ..RecordedWork::nothing() }
}

fn period(from: &str, until: &str, work: RecordedWork) -> RecordedPeriod {
    RecordedPeriod {
        intervals: 1,
        interval: TelemetryInterval { native_id: "71".into(), from: from.into(), until: until.into() },
        work,
    }
}

fn id() -> StatementId {
    hash_only()
}

pub(in crate::ledger) fn ranked(from: &str, until: &str, omitted: Option<OmittedStatements>) -> RankedStatements {
    let member = |id: &str, work| FamilyMember {
        query: NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() },
        object: None,
        object_lookup: None,
        plans: vec![],
        periods: vec![period(from, until, work)],
    };
    let statement = StatementFamily {
        id: id(),
        basis: FamilyBasis::QueryHashOnly,
        text_digest: None,
        differs_in: BTreeSet::new(),
        also_in_callers: false,
        members: vec![member("1", work(300.0, 0.0)), member("2", work(200.0, 0.0))],
        omitted: None,
    };
    RankedStatements {
        whole: vec![period(from, until, work(900.0, 40.0))],
        statements: vec![statement],
        omitted,
        compared: vec![],
        call_patterns: vec![],
        followed: vec![],
        contended: None,
        growing: None,
    }
}

/// Its queries have the same text.
pub(in crate::ledger) fn prove(statement: &mut StatementFamily) -> StatementId {
    let text = "0".repeat(64);
    statement.id = StatementId::HashAndText { hash: "0A".into(), schema: None, text_digest: text.clone() };
    (statement.basis, statement.text_digest) = (FamilyBasis::VerifiedDefinition, Some(text));
    statement.id.clone()
}

pub(in crate::ledger) fn page(ranked: &RankedStatements) -> Option<HourPage> {
    page_with(ranked, QueryIdGeneration::InTarget, b"read")
}

fn page_with(ranked: &RankedStatements, query_ids: QueryIdGeneration, input: &[u8]) -> Option<HourPage> {
    page_of(read(query_ids, input), ranked, None).unwrap()
}

fn read(query_ids: QueryIdGeneration, input: &[u8]) -> ReadInterval {
    ReadInterval {
        scope: "database-1".into(),
        source: "history".into(),
        query_ids,
        recording: IntervalRecording::Throughout,
        read_at: UtcInstant::parse("2030-05-06T05:01:00Z").unwrap(),
        input: Digest::sha256(input),
    }
}

pub(in crate::ledger) const FROM: &str = "2030-05-06T04:00:00Z";
pub(in crate::ledger) const UNTIL: &str = "2030-05-06T05:00:00Z";

#[test]
fn an_hour_with_a_row_without_a_number_was_not_measured_by_this_number() {
    let lock = WorkMeasure::Wait { class: WaitClass::Lock };
    let measured = |missing: Option<WorkMeasure>| {
        let mut ranked = ranked(FROM, UNTIL, None);
        ranked.whole[0].work.unread =
            missing.map(|measure| UnreadWork { measure, rows: 1, known: 30.0 }).into_iter().collect();
        let page = page(&ranked).unwrap();
        assert!(page.is_valid() && page.is_whole(), "the hour itself was read");
        [WorkMeasure::Elapsed, lock, WorkMeasure::Calls]
            .map(|measure| page.measured.contains(&LedgerMeasure::Work(measure)))
    };
    assert_eq!(measured(None), [true, true, true]);
    assert_eq!(measured(Some(WorkMeasure::Elapsed)), [false, true, true]);
    assert_eq!(measured(Some(lock)), [true, false, true]);
}

#[test]
fn a_closed_hour_has_the_work_of_each_statement_and_of_the_database() {
    let page = page(&ranked(FROM, UNTIL, None)).unwrap();
    assert!(page.is_valid() && page.is_whole());
    assert_eq!(page.text_rules, Some(TEXT_RULES));
    assert_eq!(page.hour, UtcHour::containing(&UtcInstant::parse(FROM).unwrap()));
    let of = |subject, measure| {
        let key = LedgerKey { subject, by: None, measure: LedgerMeasure::Work(measure) };
        page.entries.get(&key).copied()
    };
    let statement = || CauseSubject::Statement { id: id() };
    assert_eq!(of(statement(), WorkMeasure::Elapsed), Some(sum(500.0)));
    assert_eq!(of(statement(), WorkMeasure::Calls), Some(sum(20.0)));
    assert_eq!(of(CauseSubject::Database, WorkMeasure::Elapsed), Some(sum(900.0)));
    assert_eq!(of(CauseSubject::Database, WorkMeasure::Wait { class: WaitClass::Lock }), Some(sum(40.0)));
    // It waited for no lock, which needs no entry because nothing was left out.
    assert_eq!(of(statement(), WorkMeasure::Wait { class: WaitClass::Lock }), None);
    assert!(page.measured.contains(&LOCKS));
    assert!(!page.measured.contains(&LedgerMeasure::Work(WorkMeasure::Rows)), "nobody counted them");
}

#[test]
fn what_the_ranking_left_out_is_an_upper_limit_for_every_other_statement() {
    let rest = OmittedStatements {
        statements: 7,
        work: RecordedWork { extent: WorkExtent::AtLeast, ..work(9.0, 4.0) },
        unidentified: RecordedWork { elapsed_ms: None, ..work(0.0, 1.0) },
        highest: RecordedWork { elapsed_ms: None, ..work(0.0, 3.0) },
        ..OmittedStatements::nothing()
    };
    let page = page(&ranked(FROM, UNTIL, Some(rest))).unwrap();
    assert!(page.is_valid());
    let left = page.left_out[&LOCKS];
    assert_eq!((left.subjects, left.value, left.highest, left.unidentified), (7, sum_at_least(4.0), 3.0, sum(1.0)));
    let time = page.left_out[&LedgerMeasure::Work(WorkMeasure::Elapsed)];
    let all = (9.0, sum_at_least(9.0));
    assert_eq!((time.highest, time.unidentified), all, "nobody knows how much of it, so it can be all");
    let key = LedgerKey { subject: CauseSubject::Statement { id: id() }, by: None, measure: LOCKS };
    assert_eq!(page.entries[&key], sum(0.0), "its zero is known, although others were left out");
}

/// Its borders are those of a whole hour, and yet something can have run before the source began.
#[test]
fn an_hour_that_may_have_begun_late_isnt_whole() {
    let ranked = ranked(FROM, UNTIL, None);
    let recording = IntervalRecording::MaybePartly { because: PartlyRecorded::NothingOlder };
    let late = ReadInterval { recording, ..read(QueryIdGeneration::InTarget, b"read") };
    let late = page_of(late, &ranked, None).unwrap().unwrap();
    let whole = page(&ranked).unwrap();
    assert!(whole.is_whole() && !late.is_whole() && late.covered.is_whole());
    assert_eq!((&late.entries, &late.measured), (&whole.entries, &whole.measured), "what it has did run");
}

/// A restore starts another set of query IDs. A restart doesn't.
#[test]
fn hours_from_before_and_after_a_restore_arent_compared() {
    let known = |id: &str| QueryIdGeneration::Known { id: id.into() };
    let unknown = || QueryIdGeneration::Unknown { refusal: None };
    let of = |query_ids, input: &[u8]| page_with(&ranked(FROM, UNTIL, None), query_ids, input).unwrap();
    let (before, restarted) = (of(known("before"), b"first"), of(known("before"), b"second"));
    assert_eq!(before.epoch, restarted.epoch);
    let restored = of(known("after"), b"third");
    assert_ne!(before.epoch, restored.epoch);
    assert_eq!((&before.scope, &before.source), (&restored.scope, &restored.source), "it's still that database");

    let (first, second) = (of(unknown(), b"first"), of(unknown(), b"second"));
    assert!(first.is_valid() && !first.entries.is_empty(), "the numbers of the hour count all the same");
    assert_eq!(first.epoch, of(unknown(), b"first").epoch);
    for other in [&second, &before, &page(&ranked(FROM, UNTIL, None)).unwrap()] {
        assert_ne!(first.epoch, other.epoch);
    }
}

#[test]
fn a_statement_that_others_called_is_never_nothing_only_because_the_list_left_it_out() {
    let mut rest = OmittedStatements::nothing();
    rest.add_nested(&work(9.0, 4.0), true);
    let of = |rest: OmittedStatements| page(&ranked(FROM, UNTIL, Some(rest))).unwrap();
    let left = |page: &HourPage, measure| {
        page.left_out.get(&measure).map(|left| (left.value, left.highest, left.unidentified))
    };
    let page = of(rest.clone());
    assert!(page.is_valid());
    assert_eq!(left(&page, LOCKS), Some((sum(4.0), 4.0, sum(0.0))), "it can have waited that long");
    let database = LedgerKey { subject: CauseSubject::Database, by: None, measure: LOCKS };
    assert_eq!(page.entries[&database], sum(40.0), "its callers have that too");
    rest.add(&work(1.0, 2.0), true);
    rest.add_nested(&work(1.0, 1.0), false);
    assert_eq!(left(&of(rest.clone()), LOCKS), Some((sum(7.0), 4.0, sum(1.0))));
    let uncounted = RecordedTotals { waits: None, ..RecordedTotals::nothing() };
    rest.add_nested(&RecordedWork { totals: uncounted, ..work(1.0, 0.0) }, true);
    assert_eq!(left(&of(rest), LOCKS).unwrap().0, sum(40.0), "nobody knows how long, so it can be all of it");
}

#[test]
fn a_readable_secondary_has_pages_of_its_own() {
    let identity = NativeIdentity::new("2");
    let secondary = CollectedQueryPopulation::Population { identity: identity.clone() };
    let of = |population| scope("database-1", &population).unwrap();
    assert_eq!(of(CollectedQueryPopulation::Unpartitioned).as_deref(), Some("database-1"));
    assert_eq!(of(secondary), Some(format!("database-1/{}", identity.key().unwrap())));
    assert_eq!(of(CollectedQueryPopulation::Unknown), None);
    let belongs = |scope| is_history_of("database-1", scope);
    assert!(belongs("database-1") && belongs("database-1/2f") && !belongs("database-12") && !belongs("database"));
}

#[test]
fn a_long_interval_belongs_to_one_hour_or_to_none() {
    let covered = |from, until| page(&ranked(from, until, None)).map(|page| page.covered.parts().to_vec());
    assert_eq!(covered("2030-05-06T04:15:00Z", "2030-05-06T04:30:00Z"), Some(vec![(900, 1_800)]));
    assert_eq!(covered("2030-05-06T04:30:00Z", "2030-05-06T05:30:00Z"), None);
    assert_eq!(covered("2030-05-06T00:00:00Z", "2030-05-07T00:00:00Z"), None);
    let mut two = ranked(FROM, UNTIL, None);
    two.whole.push(two.whole[0].clone());
    assert_eq!(page(&two), None);
}

/// Both hours know that they were read, and the work counts once.
#[test]
fn a_short_interval_over_the_end_of_an_hour_counts_for_the_hour_in_which_it_began() {
    let of = |from, until| {
        let ranked = ranked(from, until, None);
        let page = page(&ranked)?;
        let next = next_page_of(&page, &ranked.whole[0].interval);
        Some((page, next))
    };
    let parts = |page: &HourPage| (page.hour, page.covered.parts().to_vec());
    let (page, next) = of("2030-05-06T04:57:03.400Z", "2030-05-06T05:02:03.700Z").unwrap();
    let next = next.unwrap();
    assert_eq!(parts(&page), (hour_at("2030-05-06T04:00:00Z"), vec![(3_423, 3_600)]));
    assert_eq!(parts(&next), (hour_at("2030-05-06T05:00:00Z"), vec![(0, 123)]));
    assert!(!page.entries.is_empty() && next.entries.is_empty());
    assert!(page.is_valid() && next.is_valid() && page.is_over() && !next.is_over());
    assert_eq!((&next.measured, &next.epoch, &next.input), (&page.measured, &page.epoch, &page.input));

    let (page, next) = of("2030-05-06T04:55:00Z", "2030-05-06T05:00:00Z").unwrap();
    assert_eq!((parts(&page).1, next), (vec![(3_300, 3_600)], None));
    assert!(of("2030-05-06T04:55:00Z", "2030-05-06T05:05:00Z").is_some());
    assert!(of("2030-05-06T04:55:00Z", "2030-05-06T05:05:01Z").is_none(), "too much can be work of the next hour");
}

fn hour_at(time: &str) -> UtcHour {
    UtcHour::containing(&UtcInstant::parse(time).unwrap())
}

#[test]
fn a_page_says_which_query_ran_as_often_as_the_others() {
    let mut ranked = ranked(FROM, UNTIL, None);
    assert!(page(&ranked).unwrap().matching_calls.is_empty(), "their texts aren't known");
    let id = prove(&mut ranked.statements[0]);
    let page = page(&ranked).unwrap();
    assert!(page.is_valid());
    assert_eq!(page.matching_calls[&id].values().collect::<Vec<_>>(), [&10.0, &10.0]);
}

#[test]
fn a_page_says_how_often_a_statement_failed_and_how_long_its_longest_normal_run_took() {
    let with = |failed_calls, longest_normal_ms| move |work| RecordedWork { failed_calls, longest_normal_ms, ..work };
    let ended = |of_whole: &dyn Fn(RecordedWork) -> RecordedWork| {
        let mut ranked = ranked(FROM, UNTIL, None);
        let whole = &mut ranked.whole[0].work;
        *whole = of_whole(whole.clone());
        let ends = [with(Some(3.0), Some(40.0)), with(Some(1.0), Some(90.0))];
        for (member, ends) in ranked.statements[0].members.iter_mut().zip(ends) {
            let work = &mut member.periods[0].work;
            *work = ends(work.clone());
        }
        page(&ranked).unwrap()
    };
    let key = |measure| LedgerKey { subject: CauseSubject::Statement { id: id() }, by: None, measure };
    let (failures, longest) = (key(LedgerMeasure::Failures), key(LedgerMeasure::LongestRun));
    let known = ended(&with(Some(9.0), Some(800.0)));
    assert!(known.is_valid());
    assert_eq!(known.entries[&failures], sum(4.0), "of both queries");
    assert_eq!(known.entries[&longest], LedgerValue::Highest { value: 90.0 }, "the longer one of both");
    let unknown = ended(&with(None, None));
    assert!(unknown.is_valid());
    for key in [failures, longest] {
        assert!(!unknown.measured.contains(&key.measure) && !unknown.entries.contains_key(&key), "{:?}", key.measure);
    }
}

#[test]
fn a_statement_that_was_left_out_can_have_had_the_longest_run() {
    let rest = |ms| RecordedWork { longest_normal_ms: Some(ms), failed_calls: Some(2.0), ..work(9.0, 0.0) };
    let rest = OmittedStatements {
        statements: 7,
        work: rest(700.0),
        unidentified: rest(60.0),
        highest: rest(700.0),
        ..OmittedStatements::nothing()
    };
    let page = page(&ranked(FROM, UNTIL, Some(rest))).unwrap();
    assert!(page.is_valid());
    let left = page.left_out[&LedgerMeasure::LongestRun];
    let value = |value| LedgerValue::Highest { value };
    assert_eq!((left.value, left.unidentified), (value(700.0), value(60.0)));
    assert_eq!(page.left_out[&LedgerMeasure::Failures].value, sum(2.0));
}
