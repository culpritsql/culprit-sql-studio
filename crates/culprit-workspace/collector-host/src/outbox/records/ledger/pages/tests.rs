use super::*;

fn work(measure: WorkMeasure) -> LedgerMeasure {
    LedgerMeasure::Work(measure)
}

fn sum(amount: f64, extent: WorkExtent) -> LedgerValue {
    LedgerValue::Sum { amount, extent }
}

fn application(name: &str) -> CauseSubject {
    CauseSubject::Application { name: name.into() }
}

/// Gives numbers in the order in which the subjects are asked for.
#[derive(Default)]
struct Dictionary(Vec<CauseSubject>);

impl Dictionary {
    fn number(&mut self, subject: &CauseSubject) -> Result<u64> {
        let known = self.0.iter().position(|known| known == subject);
        Ok(known.unwrap_or_else(|| {
            self.0.push(subject.clone());
            self.0.len() - 1
        }) as u64)
    }

    fn subjects(&self) -> BTreeMap<u64, CauseSubject> {
        (0..).zip(self.0.iter().cloned()).collect()
    }
}

fn place(at: i64) -> Place {
    Place { scope: "database-1".into(), source: "history".into(), at, plans: None }
}

fn plans() -> PlansOfQueries {
    let at = |text| UtcInstant::parse(text).unwrap();
    let measured = PlanInHour {
        native_id: "4711".into(),
        runs: 9_391.0,
        elapsed_ms: 1.0 / 3.0,
        cpu_ms: Some(0.123),
        logical_reads: Some(1e300),
        first: at("2030-05-06T04:00:00.001Z"),
        last: at("2030-05-06T04:59:59.999Z"),
        is_forced: Some(false),
    };
    let unknown = PlanInHour { cpu_ms: None, logical_reads: None, is_forced: None, ..measured.clone() };
    let forced = PlanInHour { is_forced: Some(true), logical_reads: None, ..measured.clone() };
    let id = |name: &str| Digest::sha256(name.as_bytes());
    let two = [(id("fast"), measured), (id("slow"), unknown)].into();
    let query = |name| LastingQueryId(id(name));
    [(query("one"), two), (query("two"), [(id("forced"), forced)].into())].into()
}

fn statement() -> StatementId {
    StatementId::HashOnly { hash: "0A".into(), schema: None }
}

fn text(digest: &str) -> StatementId {
    StatementId::HashAndText { hash: "0A".into(), schema: Some("sales".into()), text_digest: digest.into() }
}

/// Two of the same millisecond are two.
fn event(nanosecond: u32, incident: Option<&str>) -> (Digest, SeenEvent) {
    let at = UtcInstant::parse(&format!("2027-01-15T08:59:59.1230000{nanosecond}Z")).unwrap();
    (
        Digest::sha256(&nanosecond.to_le_bytes()),
        SeenEvent { at, incident: incident.map(|name| Digest::sha256(name.as_bytes())) },
    )
}

fn hour() -> HourPage {
    let key =
        |name, by: Option<&str>, measure| LedgerKey { subject: application(name), by: by.map(application), measure };
    let level = |limit| LedgerValue::Level { first: 5.5, last: -2.25, lowest: -3.0, highest: 1e300, limit };
    let exact = WorkExtent::Exact;
    let mut covered = Covered::part(0, 60).unwrap();
    covered.add(&Covered::part(900, 3_600).unwrap());
    HourPage {
        scope: "database-1".into(),
        source: "history".into(),
        hour: UtcHour(500_000),
        epoch: "first".into(),
        text_rules: Some(TextRules { redaction: 2, comparison: 300 }),
        read_at: UtcInstant::parse("2030-05-06T05:01:00.123Z").unwrap(),
        input: Digest::sha256(b"read"),
        covered,
        skipped: true,
        measured: measures().collect(),
        entries: [
            (key("shop", None, work(WorkMeasure::Elapsed)), sum(710_236.123, exact)),
            (key("shop", Some("web"), work(WorkMeasure::Elapsed)), sum(1.0 / 3.0, WorkExtent::AtLeast)),
            (key("shop", None, work(WorkMeasure::Calls)), sum(9_391.0, exact)),
            (key("web", None, LedgerMeasure::WaitingAtOnce), LedgerValue::Highest { value: 0.0 }),
            (key("web", None, LedgerMeasure::Used), level(Some(1e301))),
            (key("shop", None, LedgerMeasure::Used), level(None)),
            (LedgerKey::calls_of(statement()), sum(18_782.0, exact)),
        ]
        .into(),
        left_out: [
            (
                LedgerMeasure::Failures,
                LeftOut {
                    subjects: 200,
                    value: sum(300.0, WorkExtent::AtLeast),
                    highest: 70.5,
                    unidentified: sum(7.5, WorkExtent::AtLeast),
                },
            ),
            (
                work(WorkMeasure::Calls),
                LeftOut { subjects: 1, value: sum(4.0, exact), highest: 4.0, unidentified: sum(0.0, exact) },
            ),
        ]
        .into(),
        partly_listed: [key("shop", None, work(WorkMeasure::Calls)), LedgerKey::calls_of(statement())].into(),
        large_so_far: [LedgerKey::calls_of(statement())].into(),
        matching_calls: [(statement(), [(Digest::sha256(b"one"), 9_391.0), (Digest::sha256(b"two"), 9_389.0)].into())]
            .into(),
        plans: BTreeMap::new(),
        // Neither of the other two has a number here.
        followed: [(statement(), FollowedAs::Statement { id: text("one") }), (text("two"), FollowedAs::OneOfSeveral)]
            .into(),
        events: BTreeMap::new(),
    }
}

#[test]
fn an_hour_comes_back_as_it_was_saved() {
    for page in [hour(), HourPage { text_rules: None, ..hour() }] {
        let mut dictionary = Dictionary::default();
        let saved = write_hour(&page, |subject| dictionary.number(subject)).unwrap();
        assert_eq!(read_hour(place(500_000), &saved, &dictionary.subjects()).unwrap(), page);
    }
}

#[test]
fn the_events_of_an_hour_come_back_as_they_were_saved() {
    let highest = LedgerKey { subject: application("web"), by: None, measure: LedgerMeasure::WaitingAtOnce };
    let page = HourPage {
        measured: [highest.measure].into(),
        entries: [(highest, LedgerValue::Highest { value: 2.0 })].into(),
        left_out: BTreeMap::new(),
        partly_listed: BTreeSet::new(),
        large_so_far: BTreeSet::new(),
        matching_calls: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: [(application("web"), [event(12, Some("case-1")), event(13, None)].into())].into(),
        ..hour()
    };
    let mut dictionary = Dictionary::default();
    let saved = write_hour(&page, |subject| dictionary.number(subject)).unwrap();
    let read = read_hour(place(500_000), &saved, &dictionary.subjects()).unwrap();
    assert_eq!(read, page);
    let times = read.events.values().flatten().map(|(_, event)| event.at.as_str().to_owned());
    assert_eq!(times.collect::<std::collections::BTreeSet<_>>().len(), 2, "to the last digit");
}

#[test]
fn the_plans_of_an_hour_come_back_as_they_were_saved() {
    let page = HourPage { plans: plans(), ..hour() };
    let mut dictionary = Dictionary::default();
    let saved = write_hour(&page, |subject| dictionary.number(subject)).unwrap();
    let read = |plans| read_hour(Place { plans, ..place(500_000) }, &saved, &dictionary.subjects());
    let written = write_plans(&page).unwrap();
    assert_eq!(read(Some(written.clone())).unwrap(), page);
    assert_eq!((read(None).unwrap(), write_plans(&hour())), (hour(), None));
    for cut in [0, 1, 40, written.len() - 1] {
        assert!(read(Some(written[..cut].into())).is_err(), "{cut} bytes");
    }
    assert!(read(Some([written, vec![0]].concat())).is_err());
}

/// A database can have hundreds of pages with 18 numbers for each of 32 statements, and there is little room for them.
#[test]
fn a_subject_is_named_once_for_all_its_numbers() {
    let statement = |number: u8| StatementId::HashOnly { hash: format!("{number:02X}"), schema: None };
    let entries = |measures: &[WorkMeasure], by: Option<&str>| {
        let key = |number, &measure: &WorkMeasure| LedgerKey {
            subject: CauseSubject::Statement { id: statement(number) },
            by: by.map(application),
            measure: work(measure),
        };
        let of = |number| measures.iter().map(move |measure| (key(number, measure), sum(1.0, WorkExtent::Exact)));
        (0..10).flat_map(of).collect::<BTreeMap<_, _>>()
    };
    let bytes = |entries| {
        let page = HourPage { entries, left_out: BTreeMap::new(), partly_listed: BTreeSet::new(), ..hour() };
        let page = HourPage { large_so_far: BTreeSet::new(), matching_calls: BTreeMap::new(), ..page };
        write_hour(&page, |subject| Dictionary::default().number(subject)).unwrap().len()
    };
    let [one, two] = [&[WorkMeasure::Elapsed][..], &[WorkMeasure::Elapsed, WorkMeasure::Calls]].map(|measures| {
        let alone = entries(measures, None);
        let [of_all, caused] = [alone.clone(), entries(measures, Some("web"))].map(bytes);
        assert_eq!(caused - of_all, 10, "each names who caused it");
        of_all
    });
    assert_eq!(two - one, 1 + 10, "the measure, and then only its numbers");
}

#[test]
fn a_day_comes_back_as_it_was_saved() {
    let HourPage { scope, source, epoch, text_rules, entries, left_out, followed, .. } = hour();
    let hours = |bits| HoursOfDay::from_bits(bits);
    let measured = measures().zip([hours(0), hours(1 << 23), HoursOfDay::ALL].into_iter().cycle()).collect();
    let numbered = entries.keys().filter(|key| key.has_busiest_hours()).cloned().zip(1..);
    let busiest: BTreeMap<_, _> = numbered
        .map(|(key, number)| (key, BusiestHours { hours: hours(1 << 23 | number), amount: number.into() }))
        .collect();
    assert!(busiest.len() > 1 && busiest.len() < entries.len());
    let day = UtcDay(-3);
    let mut page = DayPage { scope, source, day, epoch, text_rules, measured, entries, busiest, left_out, followed };
    let mut dictionary = Dictionary::default();
    let saved = write_day(&page, |subject| dictionary.number(subject)).unwrap();
    assert_eq!(read_day(place(-3), &saved, &dictionary.subjects()).unwrap(), page);
    page.busiest.pop_first();
    assert!(write_day(&page, |subject| dictionary.number(subject)).is_err(), "every sum has its busiest hours");
}

/// Saved pages keep these numbers, so none of them may change.
#[test]
fn every_measure_keeps_its_saved_number() {
    let codes: Vec<_> = measures().map(code).collect();
    let expected: Vec<_> = (0..6).chain(13..17).chain(32..47).chain(6..13).chain(17..22).collect();
    assert_eq!(codes, expected);
}

#[test]
fn a_page_that_was_cut_or_names_an_unknown_subject_is_refused() {
    let mut dictionary = Dictionary::default();
    let saved = write_hour(&hour(), |subject| dictionary.number(subject)).unwrap();
    let subjects = dictionary.subjects();
    for end in 0..saved.len() {
        assert!(read_hour(place(500_000), &saved[..end], &subjects).is_err(), "cut at {end}");
    }
    let longer = [saved.as_slice(), &[0]].concat();
    assert!(read_hour(place(500_000), &longer, &subjects).is_err());
    assert!(read_hour(place(500_000), &saved, &BTreeMap::new()).is_err());
}

#[test]
fn counts_and_milliseconds_need_few_bytes() {
    let bytes = |value| {
        let mut out = Writer(Vec::new());
        out.number(value, false);
        let read = Reader(&out.0).number().unwrap().0;
        assert_eq!(read.to_bits(), f64::to_bits(value), "{value}");
        out.0.len()
    };
    assert_eq!([bytes(0.0), bytes(15.0), bytes(9_391.0), bytes(710_236.123)], [1, 1, 3, 5]);
    assert_eq!([bytes(1.0 / 3.0), bytes(-1.0), bytes(-0.0), bytes(f64::MAX)], [9; 4]);
}
