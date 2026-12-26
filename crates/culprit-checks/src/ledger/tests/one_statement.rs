//! One statement stays one finding and one incident from hour to hour, whatever each hour knows about it.
use super::*;
use crate::work_share::WorkShareDiagnosis;
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{
    NativeQueryIdentity, TelemetryInterval,
    derived_diagnosis::CollectedQueryPopulation,
    finding::Finding,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{FamilyBasis, FamilyMember, FollowedAs, RecordedPeriod, RecordedWork, StatementFamily},
        heavy::{HeavyStatement, RecordedHour},
        share::{OmittedStatements, RankedStatements},
    },
};
use culprit_protocol::{IntervalRecording, PartlyRecorded, QueryIdGeneration};

const UPDATE: &str = "UPDATE app.orders SET state = @state WHERE id = @id";
/// The source gave it the same hash.
const OTHER: &str = "UPDATE app.orders SET state = @state, note = @note WHERE id = @id";
/// The first of these hours, after a quiet day.
const FIRST: i64 = 520_000;

/// What one read says about a statement that needed ten minutes of its hour.
#[derive(Clone, Copy)]
struct Seen {
    text: Option<&'static str>,
    query: &'static str,
    /// The report also lists the query by itself.
    is_listed: bool,
}

fn seen(text: Option<&'static str>, query: &'static str) -> Seen {
    Seen { text, query, is_listed: true }
}

fn work(minutes: f64) -> RecordedWork {
    let ms = minutes * 60_000.0;
    let waits = RecordedWaits { known_ms: [(WaitClass::Lock, ms)].into(), unassigned_ms: 0.0 };
    let totals = RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() };
    RecordedWork { calls: 10.0, elapsed_ms: Some(ms), totals, ..RecordedWork::nothing() }
}

fn family(seen: &Seen, interval: &TelemetryInterval) -> StatementFamily {
    let member = FamilyMember {
        query: NativeQueryIdentity { query_id: seen.query.into(), qualifiers: BTreeMap::new() },
        object: None,
        plans: vec![],
        periods: vec![RecordedPeriod::one(interval.clone(), work(10.0))],
    };
    StatementFamily {
        id: seen.text.map_or_else(hash_only, with_text),
        basis: seen.text.map_or(FamilyBasis::QueryHashOnly, |_| FamilyBasis::VerifiedDefinition),
        text_digest: seen.text.map(text_digest),
        differs_in: BTreeSet::new(),
        also_in_callers: false,
        members: vec![member],
        omitted: None,
    }
}

/// What a collector saves from one read to the next.
struct Collector {
    pages: Vec<HourPage>,
    incidents: Vec<HeavyStatement>,
    /// What the last hour said about each of them.
    after: Vec<AfterHour>,
    /// Of the next hour that it reads.
    recording: IntervalRecording,
}

impl Collector {
    fn new() -> Self {
        Self { pages: vec![], incidents: vec![], after: vec![], recording: IntervalRecording::Throughout }
    }

    /// Nothing ran in the 24 hours before.
    fn after_a_quiet_day() -> Self {
        let mut collector = Self::new();
        for hour in -24..0 {
            collector.read(hour, 1, &[]);
        }
        collector
    }

    /// The findings of what one read says about an hour. `minute` is when it was read.
    fn read(&mut self, hour: i64, minute: u32, listed: &[Seen]) -> Vec<Finding> {
        self.read_with(hour, minute, listed, vec![])
    }

    /// `same_hash` are statements that did too little for the list.
    fn read_with(&mut self, hour: i64, minute: u32, listed: &[Seen], same_hash: Vec<StatementId>) -> Vec<Finding> {
        let hour = UtcHour(FIRST + hour);
        let start = |hour: UtcHour| hour.start().unwrap().to_string();
        let until = UtcHour(hour.0 + 1);
        let interval = TelemetryInterval { native_id: hour.0.to_string(), from: start(hour), until: start(until) };
        let mut ranked = RankedStatements::without_work(interval.clone());
        for seen in listed {
            ranked.whole[0].work.add(&work(10.0));
            ranked.statements.push(family(seen, &interval));
        }
        if !same_hash.is_empty() {
            let mut rest = OmittedStatements { same_hash, ..OmittedStatements::nothing() };
            rest.add(&work(0.1), true);
            ranked.whole[0].work.add(&rest.work);
            ranked.omitted = Some(rest);
        }
        let read = ReadInterval {
            scope: "database-1".into(),
            source: "history".into(),
            query_ids: QueryIdGeneration::InTarget,
            recording: self.recording,
            read_at: UtcInstant::parse(&start(until).replace(":00:00", &format!(":{minute:02}:00"))).unwrap(),
            input: Digest::sha256(format!("{} {minute}", hour.0).as_bytes()),
        };
        let mut page = page_of(read, &ranked).unwrap().unwrap();
        let earlier = read_earlier(&Saved(self.pages.clone(), vec![]), ["database-1"], hour).unwrap();
        let heavy = compare(&mut ranked, &mut page, &earlier).unwrap().heavy;
        assert!(ranked.is_valid() && page.is_valid());
        match self.pages.iter_mut().find(|page| page.hour == hour) {
            Some(saved) => assert_eq!(take(saved, page), Taken::Replaced),
            None => self.pages.push(page),
        }
        self.follow(hour, heavy);
        findings_of(ranked, listed)
    }

    /// Core does this with the saved incidents.
    fn follow(&mut self, hour: UtcHour, heavy: Vec<HeavyStatement>) {
        let ledger = open(self.pages.clone(), hours_to_follow(hour));
        let (history, finished) = (CollectedQueryPopulation::Unpartitioned, vec![]);
        let [start, until] = [hour.start(), hour.end()].map(Option::unwrap);
        let read = RecordedHour { history, hour: start, until, heavy, finished };
        let after = |opened: &HeavyStatement| {
            let last_seen_at = &UtcHour::containing(&opened.hour).end().unwrap();
            after_hour(OpenIncident { opened, since: &opened.hour, last_seen_at }, &read, &ledger)
        };
        self.after = self.incidents.iter().map(after).collect();
        for heavy in &read.heavy {
            let is_about = |opened: &HeavyStatement| opened.statement == heavy.statement;
            if !self.incidents.iter().any(is_about) {
                self.incidents.extend(opening(heavy, &ledger));
            }
        }
    }
}

fn findings_of(ranked: RankedStatements, listed: &[Seen]) -> Vec<Finding> {
    // Another query of the report, so the report says of its queries which statements they are.
    let mut scan = ScanFixture::healthy().query("7", "SELECT 7", |query| {
        query.statement = Some(StatementId::HashOnly { hash: "0F".into(), schema: None });
    });
    for seen in listed.iter().filter(|seen| seen.is_listed) {
        let id = seen.text.map_or_else(hash_only, with_text);
        scan = scan.query(seen.query, seen.text.unwrap_or("Its text is missing"), |query| query.statement = Some(id));
    }
    let scan = scan.workload(|workload| workload.contributors = Some(ranked)).admit();
    findings(&scan, &WorkShareDiagnosis)
}

/// The finding of the only statement.
fn only(findings: Vec<Finding>) -> Finding {
    let [finding] = <[_; 1]>::try_from(findings).unwrap_or_else(|other| panic!("one finding: {other:#?}"));
    finding
}

fn ids(findings: &[Finding]) -> BTreeSet<String> {
    findings.iter().map(|finding| finding.id.to_string()).collect()
}

#[test]
fn a_text_that_comes_or_goes_changes_neither_the_finding_nor_the_incident() {
    for texts in [[None, Some(UPDATE), None], [Some(UPDATE), None, Some(UPDATE)]] {
        let mut collector = Collector::after_a_quiet_day();
        let [first, second, third] =
            [0, 1, 2].map(|hour| only(collector.read(hour, 1, &[seen(texts[hour as usize], "42")])));
        assert_eq!([&second.id, &third.id], [&first.id; 2], "{texts:?}");
        assert_eq!((collector.incidents.len(), &collector.after[..]), (1, &[AfterHour::GoesOn][..]), "{texts:?}");
    }
}

#[test]
fn a_statement_keeps_its_finding_when_the_report_lists_another_query_of_it_or_none() {
    for text in [None, Some(UPDATE)] {
        let mut collector = Collector::after_a_quiet_day();
        let listed = only(collector.read(0, 1, &[seen(text, "42")]));
        let hidden = only(collector.read(1, 1, &[Seen { is_listed: false, ..seen(text, "42") }]));
        let other = only(collector.read(2, 1, &[seen(text, "43")]));
        assert_eq!([&hidden.id, &other.id], [&listed.id; 2], "{text:?}");
        assert_eq!((listed.subject.name.as_str(), other.subject.name.as_str()), ("42", "43"));
        assert_eq!(collector.incidents.len(), 1);
        // It didn't run for an hour.
        collector.read(3, 1, &[]);
        assert_eq!(only(collector.read(4, 1, &[seen(text, "42")])).id, listed.id, "{text:?}");
        assert_eq!((collector.incidents.len(), &collector.after[..]), (1, &[AfterHour::GoesOn][..]));
    }
}

#[test]
fn an_hour_that_is_read_again_with_more_texts_or_with_fewer_changes_nothing() {
    for (before, after) in [(None, Some(UPDATE)), (Some(UPDATE), None)] {
        let mut collector = Collector::after_a_quiet_day();
        let first = only(collector.read(0, 1, &[seen(before, "42")]));
        let again = only(collector.read(0, 2, &[seen(after, "42")]));
        let next = only(collector.read(1, 1, &[seen(after, "42")]));
        assert_eq!([&again.id, &next.id], [&first.id; 2], "{before:?}");
        assert_eq!((collector.incidents.len(), &collector.after[..]), (1, &[AfterHour::GoesOn][..]), "{before:?}");
    }
}

#[test]
fn two_texts_with_one_hash_stay_two_statements() {
    let both = [seen(Some(UPDATE), "42"), seen(Some(OTHER), "43")];
    let mut collector = Collector::after_a_quiet_day();
    let together = ids(&collector.read(0, 1, &both));
    assert_eq!((together.len(), collector.incidents.len()), (2, 2));
    let alone = both.map(|seen| only(collector.read(1, 1 + u32::from(seen.query == "43"), &[seen])).id.to_string());
    assert_eq!(BTreeSet::from(alone), together, "each keeps its own");

    // The hour before knew only the hash. One new text has to be that statement. Of two, it can be either.
    let mut collector = Collector::after_a_quiet_day();
    let by_hash = only(collector.read(0, 1, &[seen(None, "41")])).id;
    let mut again = ids(&collector.read(0, 2, &both));
    assert_eq!((again.len(), again.insert(by_hash.to_string())), (2, true), "neither of them");

    let mut collector = Collector::after_a_quiet_day();
    let by_hash = only(collector.read(0, 1, &[seen(None, "42")])).id;
    assert_eq!(only(collector.read(1, 1, &both[..1])).id, by_hash);
    assert_ne!(only(collector.read(2, 1, &both[1..])).id, by_hash, "the first text has it already");
    assert_eq!((collector.incidents.len(), &collector.after[..]), (1, &[AfterHour::Undecided][..]));
}

#[test]
fn a_hash_that_can_be_either_of_two_statements_belongs_to_neither_and_says_so() {
    let (one, other) = (seen(Some(UPDATE), "42"), seen(Some(OTHER), "43"));
    let by_hash = seen(None, "44");
    let mut collector = Collector::after_a_quiet_day();
    let mut known = ids(&collector.read(0, 1, &[one, other]));
    for hour in 1..=4 {
        let finding = only(collector.read(hour, 1, &[by_hash]));
        assert_eq!(known.insert(finding.id.to_string()), hour == 1, "one finding of its own");
        assert!(finding.caveats.iter().any(|caveat| caveat.contains("more than one statement")), "{finding:#?}");
        // Neither incident goes on with it, and neither is over because of it.
        assert_eq!(
            (collector.incidents.len(), &collector.after[..]),
            (2, &[AfterHour::Undecided, AfterHour::Undecided][..])
        );
    }

    // Next to a statement with a text it is another one, or a part of it. Nobody knows which.
    let mut collector = Collector::after_a_quiet_day();
    let first = ids(&collector.read(0, 1, &[one, by_hash]));
    assert_eq!(first.len(), 2);
    let alone = only(collector.read(1, 1, &[by_hash]));
    assert!(first.contains(alone.id.as_str()), "it's still not the other one");
    assert_eq!(ids(&collector.read(2, 1, &[one, by_hash])), first);
    assert_eq!(collector.incidents.len(), 1, "only the one with a text can be followed");
}

fn followed(id: &StatementId) -> FollowedAs {
    FollowedAs::Statement { id: id.clone() }
}

#[test]
fn the_hours_of_a_statement_count_whatever_each_of_them_knew() {
    let (one, by_hash) = (with_text(UPDATE), hash_only());
    let of = |hour, id: &StatementId, as_before: Option<FollowedAs>| {
        let mut page = at(hour, page(1, Covered::whole(), &[(statement(id.clone()), sum(5.0))]));
        page.followed.extend(as_before.map(|followed| (id.clone(), followed)));
        page
    };
    let pages = vec![
        of(97, &one, None),
        of(98, &by_hash, Some(followed(&one))),
        of(99, &by_hash, Some(FollowedAs::OneOfSeveral)),
    ];
    let read = |id: &StatementId| -> Vec<_> {
        let ledger = open(pages.clone(), HoursBefore { before: UtcHour(100), hours: 3 });
        ledger.hours(&statement(id.clone())).map(|(_, reading)| reading).collect()
    };
    assert_eq!(read(&one), [Reading::known(sum(5.0)), Reading::known(sum(5.0)), between(0.0, 5.0)]);
    // For the hash alone, all of it is possible and nothing is certain.
    assert_eq!(read(&by_hash), [between(0.0, 5.0); 3]);

    // Two parts of one hour, of which only the second one had the text.
    let mut hour = HourPage { covered: part(0, 1_800), ..of(97, &by_hash, None) };
    let rest = HourPage { covered: part(1_800, 3_600), ..of(97, &one, Some(followed(&by_hash))) };
    let rest = HourPage { input: Digest::sha256(b"rest"), ..rest };
    assert_eq!(take(&mut hour, rest), Taken::Added);
    let ledger = open(vec![hour.clone()], HoursBefore { before: UtcHour(98), hours: 1 });
    let both: Vec<_> = ledger.hours(&statement(by_hash.clone())).map(|(_, reading)| reading).collect();
    assert_eq!(both, [Reading::known(sum(10.0))]);
    let of_day = day([hour]).unwrap();
    assert_eq!(of_day.entries, [(statement(by_hash.clone()), sum(10.0))].into());
    assert_eq!(of_day.busiest[&statement(by_hash)].amount, 10.0);
}

#[test]
fn an_hour_whose_parts_disagree_belongs_to_neither() {
    let of = |from, until, as_before| {
        let mut page = page(1, part(from, until), &[(statement(hash_only()), sum(5.0))]);
        page.followed.insert(hash_only(), as_before);
        HourPage { input: Digest::sha256(format!("{from}").as_bytes()), ..page }
    };
    let mut hour = of(0, 1_800, followed(&with_text(UPDATE)));
    assert_eq!(take(&mut hour, of(1_800, 3_600, followed(&with_text(OTHER)))), Taken::Added);
    assert_eq!(hour.followed_as(&hash_only()), FollowedAs::OneOfSeveral);
    let of_day = day([hour]).unwrap();
    assert_eq!((of_day.entries, of_day.busiest), (BTreeMap::new(), BTreeMap::new()));
    let left = of_day.left_out[&LOCKS];
    assert_eq!((left.subjects, left.value, left.highest, left.unidentified), (1, sum(10.0), 10.0, sum(10.0)));
    assert_eq!(of_day.followed, [(hash_only(), FollowedAs::OneOfSeveral)].into());
}

#[test]
fn a_day_says_how_its_last_hours_followed_each_statement() {
    let (one, other, by_hash) = (with_text(UPDATE), with_text(OTHER), hash_only());
    let of = |hour, id: &StatementId, as_before| {
        let mut page = at(hour, page(1, Covered::whole(), &[(statement(id.clone()), sum(5.0))]));
        page.follow([(id.clone(), as_before)].into());
        page
    };
    let hours = [
        of(97, &by_hash, followed(&by_hash)),
        of(98, &one, followed(&by_hash)),
        of(99, &other, followed(&other)),
        of(100, &by_hash, FollowedAs::OneOfSeveral),
    ];
    let day = day(hours).unwrap();
    // The first two are one statement. The last one can be this or the other.
    let amounts = |id: &StatementId| day.entries.get(&statement(id.clone())).copied();
    assert_eq!([&by_hash, &one, &other].map(amounts), [Some(sum_at_least(10.0)), None, Some(sum_at_least(5.0))]);
    let expected =
        [(by_hash, FollowedAs::OneOfSeveral), (one, followed(&hash_only())), (other.clone(), followed(&other))];
    assert_eq!(day.statements(), expected.into());
}

#[test]
fn a_statement_that_the_read_does_not_list_can_have_the_hash_too() {
    let is_doubtful = |finding: &Finding| finding.caveats.iter().any(|one| one.contains("more than one statement"));
    let mut collector = Collector::after_a_quiet_day();
    let by_hash = only(collector.read(0, 1, &[seen(None, "42")]));
    let listed = only(collector.read_with(1, 1, &[seen(Some(UPDATE), "42")], vec![with_text(OTHER)]));
    assert_ne!(listed.id, by_hash.id, "the first hour can be the one that isn't listed");
    let later = only(collector.read(2, 1, &[seen(None, "42")]));
    assert!(is_doubtful(&later) && later.id != listed.id && later.id != by_hash.id, "{later:#?}");

    let listed = only(collector.read_with(3, 1, &[seen(None, "42")], vec![with_text(OTHER)]));
    assert!(is_doubtful(&listed), "{listed:#?}");
}

#[test]
fn a_weekly_job_is_known_by_a_week_that_had_another_name_for_it() {
    for texts in [[None, Some(UPDATE)], [Some(UPDATE), None]] {
        let mut collector = Collector::new();
        collector.read(-7 * 24, 1, &[seen(texts[0], "42")]);
        for hour in -24..0 {
            collector.read(hour, 1, &[]);
        }
        let finding = only(collector.read(0, 1, &[seen(texts[1], "42")]));
        assert!(finding.summary.contains("looks like a planned job"), "{texts:?}: {}", finding.summary);
        assert_eq!(collector.incidents, []);
    }
}

/// Somebody emptied the history of the source, and since then it numbers its queries from 1 again.
#[test]
fn a_query_number_that_another_statement_has_by_now_brings_nothing_from_the_former_one() {
    for nobody_read_the_hour_between in [false, true] {
        let mut collector = Collector::after_a_quiet_day();
        let before = only(collector.read(0, 1, &[seen(Some(UPDATE), "1")]));
        if !nobody_read_the_hour_between {
            collector.read(1, 1, &[]);
        }
        let after = only(collector.read(2, 1, &[seen(Some(OTHER), "1")]));
        assert_ne!(after.id, before.id);
        assert_eq!((&before.subject.name, &after.subject.name), (&"1".into(), &"1".into()));

        assert_eq!(collector.incidents[0].statement, with_text(UPDATE));
        assert_eq!(collector.after[0], AfterHour::Undecided, "the other statement doesn't carry it on");
        let others: Vec<_> = collector.incidents[1..].iter().map(|opened| &opened.statement).collect();
        // With a gap, nobody knows whether the other one is new.
        let expected = if nobody_read_the_hour_between { vec![] } else { vec![with_text(OTHER)] };
        assert_eq!(others, expected.iter().collect::<Vec<_>>());

        let ledger = open(collector.pages.clone(), HoursBefore { before: UtcHour(FIRST + 3), hours: 3 });
        let hours =
            |text| -> Vec<_> { ledger.hours(&statement(with_text(text))).map(|(_, reading)| reading).collect() };
        let (ten_minutes, none) = (Reading::known(sum(600_000.0)), Reading::known(sum(0.0)));
        let between = if nobody_read_the_hour_between { NO_PAGE } else { none };
        assert_eq!(hours(UPDATE), [ten_minutes, between, none]);
        assert_eq!(hours(OTHER), [none, between, ten_minutes]);
    }
}

/// Somebody cleared or switched on the history in the middle of an hour. What it doesn't have can have run before.
#[test]
fn an_hour_that_may_have_begun_late_is_no_quiet_hour_and_says_nothing_about_what_is_normal() {
    let after = |late: Option<i64>| {
        let mut collector = Collector::after_a_quiet_day();
        collector.read(0, 1, &[seen(Some(UPDATE), "42")]);
        let after = [1, 2, 3, 4].map(|hour| {
            collector.recording = match late {
                Some(late) if late == hour => IntervalRecording::MaybePartly { because: PartlyRecorded::NothingOlder },
                _ => IntervalRecording::Throughout,
            };
            collector.read(hour, 1, &[]);
            collector.after[0].clone()
        });
        (after, collector)
    };
    let ends = |after: AfterHour| match after {
        AfterHour::Undecided => None,
        AfterHour::Over { quiet } => Some((quiet.start.0 - FIRST, quiet.end.0 - FIRST)),
        other => panic!("{other:?}"),
    };
    assert_eq!(after(None).0.map(ends), [None, None, Some((1, 4)), Some((1, 4))]);
    let (late, mut collector) = after(Some(2));
    assert_eq!(late.map(ends), [None, None, None, Some((1, 5))], "it takes another quiet hour");

    // A statement that is in none of the hours before can have run in the one that began late.
    collector.recording = IntervalRecording::Throughout;
    collector.read(5, 1, &[seen(Some(OTHER), "43")]);
    assert_eq!(collector.incidents.len(), 1, "nobody knows whether it's new");
    let (_, mut whole) = after(None);
    whole.read(5, 1, &[seen(Some(OTHER), "43")]);
    assert_eq!(whole.incidents.len(), 2);
}
