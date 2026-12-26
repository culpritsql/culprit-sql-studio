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
    [(id("one"), two), (id("two"), [(id("forced"), forced)].into())].into()
}

fn statement() -> StatementId {
    StatementId::HashOnly { hash: "0A".into(), schema: None }
}

fn text(digest: &str) -> StatementId {
    StatementId::HashAndText { hash: "0A".into(), schema: Some("sales".into()), text_digest: digest.into() }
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
fn the_plans_of_an_hour_come_back_as_they_were_saved() {
    let page = HourPage { plans: plans(), ..hour() };
    let mut dictionary = Dictionary::default();
    let saved = write_hour(&page, |subject| dictionary.number(subject)).unwrap();
    let read = |plans| read_hour(Place { plans, ..place(500_000) }, &saved, &dictionary.subjects());
    let written = write_plans(&page.plans).unwrap();
    assert_eq!(read(Some(written.clone())).unwrap(), page);
    assert_eq!((read(None).unwrap(), write_plans(&BTreeMap::new())), (hour(), None));
    for cut in [0, 1, 40, written.len() - 1] {
        assert!(read(Some(written[..cut].into())).is_err(), "{cut} bytes");
    }
    assert!(read(Some([written, vec![0]].concat())).is_err());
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
    let expected: Vec<_> = (0..6).chain(13..17).chain(32..47).chain(6..13).chain(17..19).collect();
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
