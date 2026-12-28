use super::*;

fn part(from: u16, until: u16) -> Covered {
    Covered::part(from, until).unwrap()
}

#[test]
fn an_hour_belongs_to_one_day_of_utc() {
    let hour = |at: &str| UtcHour::containing(&UtcInstant::parse(at).unwrap());
    assert_eq!(hour("1970-01-02T01:59:59Z"), UtcHour(25));
    assert_eq!(hour("1970-01-02T02:00:00Z"), UtcHour(26));
    let from = |at: &str| UtcHour::starting_from(&UtcInstant::parse(at).unwrap());
    assert_eq!((from("1970-01-02T02:00:00Z"), from("1970-01-02T02:00:00.001Z")), (UtcHour(26), UtcHour(27)));
    assert_eq!(hour("2030-05-07T00:30:00+02:00"), hour("2030-05-06T22:00:00Z"));
    assert_eq!(
        (UtcHour(25).in_day(), UtcHour(23).in_day(), UtcHour(-1).in_day()),
        ((UtcDay(1), 1), (UtcDay(0), 23), (UtcDay(-1), 23))
    );
    assert_eq!(UtcHour(25).earlier(2), UtcHour(23));
}

#[test]
fn a_month_has_all_hours_of_its_days() {
    let hour = |at: &str| UtcHour::containing(&UtcInstant::parse(at).unwrap());
    let february = hour("2028-02-01T00:00:00Z")..hour("2028-03-01T00:00:00Z");
    assert_eq!(february.end.0 - february.start.0, 29 * 24);
    for within in [february.start, hour("2028-02-29T23:00:00Z")] {
        assert_eq!(within.month(), Some(february.clone()));
    }
    assert_eq!(february.end.month().unwrap().start, february.end);
    let december = hour("2030-12-31T23:00:00Z").month().unwrap();
    assert_eq!(december.end, hour("2031-01-01T00:00:00Z"));
    assert_eq!(UtcHour(i64::MAX).month(), None);
}

#[test]
fn the_hours_of_a_day_are_counted_once() {
    assert_eq!(UtcDay(-1).hours().map(UtcHour::in_day).next_back(), Some((UtcDay(-1), 23)));
    assert_eq!((UtcDay(3).hours().count(), UtcDay(3).earlier(2)), (24, UtcDay(1)));
    let of = |hours: &[u32]| {
        let mut read = HoursOfDay::default();
        hours.iter().for_each(|&hour| read.insert(hour));
        read
    };
    let read = of(&[0, 23, 23]);
    assert_eq!((read.count(), read.contains(23), read.contains(22)), (2, true, false));
    assert_eq!((read.and(of(&[23, 5])), read.or(of(&[5]))), (of(&[23]), of(&[0, 5, 23])));
    assert_eq!((of(&[24]), of(&(0..24).collect::<Vec<_>>())), (HoursOfDay::default(), HoursOfDay::ALL));
}

#[test]
fn the_parts_of_an_hour_become_a_whole_one() {
    assert!(Covered::part(5, 5).is_err() && Covered::part(0, 3601).is_err());
    let mut covered = part(0, 60);
    covered.add(&part(120, 180));
    assert_eq!(covered.parts(), [(0, 60), (120, 180)]);
    assert!(covered.contains(&part(130, 180)) && !covered.contains(&part(50, 130)));
    assert!(!covered.overlaps(&part(60, 120)) && covered.overlaps(&part(59, 61)));
    covered.add(&part(60, 120));
    assert_eq!((covered.parts(), covered.is_whole()), (&[(0, 180)][..], false));
    covered.add(&part(180, 3600));
    assert!(covered.is_whole() && covered == Covered::whole());
}

const LOCKS: LedgerMeasure = LedgerMeasure::Work(WorkMeasure::Wait { class: crate::WaitClass::Lock });

fn key(name: &str, by: Option<&str>) -> LedgerKey {
    let application = |name: &str| CauseSubject::Application { name: name.into() };
    LedgerKey { subject: application(name), by: by.map(application), measure: LOCKS }
}

fn sum(amount: f64) -> LedgerValue {
    LedgerValue::Sum { amount, extent: WorkExtent::Exact }
}

fn valid(change: impl FnOnce(&mut HourPage)) -> bool {
    let mut page = page();
    change(&mut page);
    page.is_valid()
}

fn page() -> HourPage {
    HourPage {
        scope: "database-1".into(),
        source: "history".into(),
        hour: UtcHour(500_000),
        epoch: "first".into(),
        text_rules: None,
        read_at: UtcInstant::parse("2030-05-06T05:01:00Z").unwrap(),
        input: Digest::sha256(b"read"),
        covered: Covered::whole(),
        skipped: false,
        measured: [LOCKS].into(),
        entries: [(key("shop", None), sum(8.0)), (key("shop", Some("web")), sum(5.0))].into(),
        left_out: [(LOCKS, LeftOut { subjects: 2, value: sum(1.0), highest: 0.5, unidentified: sum(1.0) })].into(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    }
}

#[test]
fn the_end_of_an_hour_can_arrive_before_the_hour_is_complete() {
    let mut hour = HourPage { covered: part(0, 900), ..page() };
    assert!(!hour.is_over());
    hour.covered.add(&part(1800, 3600));
    assert!(hour.is_over());
    assert!(!hour.is_whole());
    hour.covered.add(&part(900, 1800));
    assert!(hour.is_over() && hour.is_whole());
}

#[test]
fn an_hour_with_a_gap_or_with_skipped_statements_is_not_whole() {
    let whole = |covered, skipped| HourPage { covered, skipped, ..page() }.is_whole();
    assert!(whole(Covered::whole(), false));
    assert!(!whole(part(0, 1800), false) && !whole(Covered::whole(), true));
}

/// What somebody caused is a part of a number that has its busiest hours already.
#[test]
fn a_day_keeps_the_busiest_hours_only_of_a_sum_of_the_subject_itself() {
    let longest = |by| LedgerKey { measure: LedgerMeasure::LongestRun, ..key("shop", by) };
    assert!(key("shop", None).has_busiest_hours());
    for other in [key("shop", Some("web")), longest(None), longest(Some("web"))] {
        assert!(!other.has_busiest_hours(), "{other:?}");
    }
}

#[test]
fn a_page_has_only_numbers_that_it_can_explain() {
    assert!(valid(|_| ()));
    assert!(!valid(|page| page.scope.clear()));
    assert!(!valid(|page| page.source.clear()));
    assert!(!valid(|page| page.epoch.clear()));
    assert!(!valid(|page| page.covered = Covered::default()));
    assert!(!valid(|page| page.measured.clear()));
    assert!(!valid(|page| page.left_out.get_mut(&LOCKS).unwrap().subjects = 0));
    // The rest needs a measure that was read, too.
    assert!(!valid(|page| _ = page.left_out.insert(LedgerMeasure::Failures, page.left_out[&LOCKS])));
    let unidentified = |part| valid(|page| page.left_out.get_mut(&LOCKS).unwrap().unidentified = part);
    assert!(unidentified(sum(0.0)) && !unidentified(LedgerValue::Highest { value: 0.0 }));
    let highest = |part| valid(|page| page.left_out.get_mut(&LOCKS).unwrap().highest = part);
    assert!(highest(0.0) && highest(1.0));
    for part in [1.5, -1.0, f64::NAN] {
        assert!(!unidentified(sum(part)) && !highest(part));
    }
    let partly = |key, left_out| {
        valid(|page| {
            page.partly_listed = [key].into();
            page.left_out.retain(|_, _| left_out);
        })
    };
    assert!(partly(key("shop", None), true));
    assert!(!partly(key("shop", Some("web")), true) && !partly(key("web", None), true));
    assert!(!partly(key("shop", None), false), "nothing was left out");
    let large = |key| valid(|page| page.large_so_far = [key].into());
    assert!(large(key("shop", None)) && !large(key("shop", Some("web"))) && !large(key("web", None)));
    // The part that somebody caused needs the number that it's a part of.
    assert!(!valid(|page| _ = page.entries.remove(&key("shop", None))));
    assert!(!valid(|page| _ = page.entries.insert(key("", None), sum(1.0))));
    let with = |value| valid(|page| _ = page.entries.insert(key("shop", None), value));
    assert!(with(sum(0.0)));
    assert!(!with(sum(-1.0)) && !with(sum(f64::NAN)) && !with(LedgerValue::Highest { value: 1.0 }));
}

#[test]
fn a_plan_needs_runs_that_ended_in_their_order() {
    let at = |minute: u32| UtcInstant::parse(&format!("2030-05-06T04:{minute:02}:00Z")).unwrap();
    let of = |change: &dyn Fn(&mut PlanInHour)| {
        valid(|page| {
            let (first, last) = (at(1), at(2));
            let (runs, elapsed_ms, cpu_ms) = (20.0, 5.0, Some(0.0));
            let mut plan = PlanInHour {
                native_id: "7".into(),
                runs,
                elapsed_ms,
                cpu_ms,
                logical_reads: None,
                first,
                last,
                is_forced: None,
            };
            change(&mut plan);
            page.plans.insert(LastingQueryId(Digest::sha256(b"query")), [(Digest::sha256(b"plan"), plan)].into());
        })
    };
    assert!(of(&|_| ()) && of(&|plan| plan.last = at(1)));
    assert!(!of(&|plan| plan.last = at(0)));
    assert!(!of(&|plan| plan.native_id.clear()));
    assert!(!of(&|plan| plan.runs = 0.0) && !of(&|plan| plan.elapsed_ms = f64::NAN));
    assert!(!of(&|plan| plan.cpu_ms = Some(-1.0)) && !of(&|plan| plan.logical_reads = Some(f64::INFINITY)));
    assert!(!valid(|page| _ = page.plans.insert(LastingQueryId(Digest::sha256(b"query")), BTreeMap::new())));
}

#[test]
fn a_level_stays_between_its_lowest_and_highest_value() {
    let used = |first, last, lowest, highest, limit| {
        valid(|page| {
            page.measured.insert(LedgerMeasure::Used);
            let key = LedgerKey { subject: CauseSubject::Database, by: None, measure: LedgerMeasure::Used };
            page.entries.insert(key, LedgerValue::Level { first, last, lowest, highest, limit });
        })
    };
    assert!(used(2.0, 3.0, 1.0, 4.0, Some(9.0)) && used(2.0, 2.0, 2.0, 2.0, None));
    assert!(!used(2.0, 3.0, 2.5, 4.0, None) && !used(2.0, 3.0, 1.0, 2.5, None));
    assert!(!used(2.0, 3.0, 1.0, 4.0, Some(f64::INFINITY)));
}

#[test]
fn each_measure_combines_its_parts_in_one_way() {
    let sums = [LOCKS, LedgerMeasure::Failures, LedgerMeasure::SecondsRead, LedgerMeasure::SecondsNearLimit];
    assert!(sums.iter().all(|measure| measure.combined() == Combined::Sum));
    let highest = [LedgerMeasure::LongestRun, LedgerMeasure::WaitingAtOnce, LedgerMeasure::UnreadMinutes];
    assert!(highest.iter().all(|measure| measure.combined() == Combined::Highest));
    assert_eq!(LedgerMeasure::Used.combined(), Combined::Level);
}

#[test]
fn a_reading_says_what_is_certain() {
    let of = |least, most, rest| Reading::Read { least: sum(least), most, rest };
    let says = |reading: Reading| (reading.exact(), reading.proven(), reading.possible(), reading.is_whole());
    assert_eq!(says(Reading::known(sum(5.0))), (Some(sum(5.0)), Some(5.0), Some(5.0), true));
    assert_eq!(says(Reading::at_least(sum(5.0))), (None, Some(5.0), Some(5.0), false));
    assert_eq!(says(of(5.0, 7.0, Rest::Nothing)), (None, Some(5.0), Some(7.0), true));
    for rest in [Rest::Lost, Rest::ToCome] {
        assert_eq!(says(of(5.0, 7.0, rest)), (None, Some(5.0), Some(7.0), false));
    }
    assert_eq!(says(Reading::NotRead(NotRead::NoPage)), (None, None, None, false));
}

#[test]
fn queries_match_only_in_a_statement_whose_runs_were_counted() {
    let of = |own: f64, change: fn(&mut HourPage)| {
        valid(|page| {
            let id = StatementId::HashOnly { hash: "0A".into(), schema: None };
            let calls = LedgerKey::calls_of(id.clone());
            page.measured.insert(calls.measure);
            page.entries.insert(calls, sum(20.0));
            page.matching_calls.insert(id, [(Digest::sha256(b"query"), own)].into());
            change(page);
        })
    };
    assert!(of(10.0, |_| ()) && of(20.0, |_| ()));
    assert!(!of(21.0, |_| ()) && !of(-1.0, |_| ()) && !of(f64::NAN, |_| ()));
    assert!(!of(10.0, |page| page.entries.retain(|key, _| key.measure == LOCKS)));
    assert!(!of(10.0, |page| page.matching_calls.values_mut().for_each(BTreeMap::clear)));
}

/// Without anything else said, a statement goes on under its own ID.
#[test]
fn a_page_says_how_a_statement_goes_on_only_if_its_numbers_do_not() {
    let id = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    let on = |hash: &str| FollowedAs::Statement { id: id(hash) };
    let mut page = page();
    for hash in ["0A", "0B", "0C"] {
        let calls = LedgerKey::calls_of(id(hash));
        page.measured.insert(calls.measure);
        page.entries.insert(calls, sum(20.0));
    }
    let own = (id("0A"), on("0A"));
    let others = [(id("0B"), on("0F")), (id("0C"), FollowedAs::OneOfSeveral), (id("0D"), on("0D"))];
    let all: BTreeMap<_, _> = others.iter().cloned().chain([own.clone()]).collect();
    page.follow(all.clone());
    assert_eq!(page.followed, others.into(), "0D has no number here");
    assert_eq!(page.statements(), all);
    assert!(page.is_valid());
    page.followed.extend([own]);
    assert!(!page.is_valid());
}

#[test]
fn a_part_of_an_hour_has_its_first_and_last_time() {
    let hour = UtcHour::containing(&UtcInstant::parse("2030-05-06T04:00:00Z").unwrap());
    let mut covered = Covered::part(600, 900).unwrap();
    covered.add(&Covered::part(1_200, 1_500).unwrap());
    let part = covered.part_of(hour).unwrap();
    let times = (part.from.as_str(), part.until.as_str(), part.seconds);
    assert_eq!(times, ("2030-05-06T04:10:00Z", "2030-05-06T04:25:00Z", 600));
    assert_eq!((Covered::whole().part_of(hour), Covered::default().part_of(hour)), (None, None));
}

#[test]
fn an_event_is_of_the_hour_and_of_a_subject_that_the_hour_has() {
    let shop = key("shop", None).subject;
    let with = |subject: &CauseSubject, at: &str, measure| {
        valid(|page| {
            let event = SeenEvent { at: UtcInstant::parse(at).unwrap(), incident: None };
            page.events = [(subject.clone(), [(Digest::sha256(b"one"), event)].into())].into();
            page.measured = [measure].into();
            page.left_out.clear();
            page.partly_listed.clear();
            page.large_so_far.clear();
            let entry = LedgerKey { measure, ..key("shop", None) };
            let value = match measure.combined() {
                Combined::Highest => LedgerValue::Highest { value: 2.0 },
                _ => sum(2.0),
            };
            page.entries = [(entry, value)].into();
        })
    };
    let inside = page().hour.start().unwrap().as_str().to_owned();
    assert!(with(&shop, &inside, LedgerMeasure::WaitingAtOnce));
    assert!(!with(&shop, "2001-01-01T00:00:00Z", LedgerMeasure::WaitingAtOnce));
    assert!(!with(&key("web", None).subject, &inside, LedgerMeasure::WaitingAtOnce));
    assert!(!with(&shop, &inside, LedgerMeasure::Failures), "the same event again would add up");
}
