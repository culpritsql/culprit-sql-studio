use super::*;
use crate::ledger::take;
use culprit_model::plan::deadlock::DeadlockProcess;
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

const MIDNIGHT: i64 = 20_000 * 86_400_000;
const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;

fn at(millis: i64) -> UtcInstant {
    UtcInstant::from_millis(MIDNIGHT + millis).unwrap()
}

/// Two sessions locked the rows of these tables in opposite order.
fn graph(at: &UtcInstant, sessions: [u32; 2], tables: &[&str]) -> Deadlock {
    let process = |session: u32| DeadlockProcess {
        id: format!("process{session}"),
        session: Some(session.to_string()),
        ..DeadlockProcess::default()
    };
    let mut graph = Deadlock::new("made up", Some(at.as_str().into()), sessions.map(process).into(), vec![]);
    graph.objects = tables.iter().map(|&table| table.to_owned()).collect();
    graph
}

fn orders(at: &UtcInstant) -> Deadlock {
    graph(at, [55, 56], &["shop.lines", "shop.orders"])
}

/// Each deadlock of these tests has an incident with the name of its time.
fn incident(millis: i64) -> Digest {
    Digest::sha256(&millis.to_le_bytes())
}

/// What one collector saves of one database.
#[derive(Default)]
struct Reads {
    saved: Vec<HourPage>,
}

impl Reads {
    fn read(&mut self, source: &str, deadlocks: &[(Deadlock, Option<Digest>)]) -> Vec<RepeatedDeadlock> {
        let named: Vec<_> = deadlocks.iter().map(|(graph, _)| (&graph.at, sessions(graph))).collect();
        let read = ReadInterval {
            scope: "database shop".into(),
            source: source.into(),
            query_ids: QueryIdGeneration::InTarget,
            recording: IntervalRecording::Throughout,
            read_at: at(48 * HOUR),
            input: Digest::json(&(source, named)).unwrap(),
        };
        let deadlocks: Vec<_> =
            deadlocks.iter().map(|(graph, incident)| ReadDeadlock { graph, incident: incident.clone() }).collect();
        let seen = see_deadlocks(&read, &deadlocks, &self.saved).unwrap();
        for page in seen.pages {
            assert!(page.is_valid(), "{page:?}");
            let same = |known: &&mut HourPage| (&known.source, known.hour) == (&page.source, page.hour);
            match self.saved.iter_mut().find(same) {
                Some(known) => {
                    take(known, page);
                    assert!(known.is_valid(), "{known:?}");
                }
                None => self.saved.push(page),
            }
        }
        seen.repeated
    }

    /// One read of the collector that found the same deadlock at these times. Each opened an incident.
    fn orders(&mut self, times: &[i64]) -> u32 {
        let deadlocks: Vec<_> = times.iter().map(|&time| (orders(&at(time)), Some(incident(time)))).collect();
        let [again] = &self.read("collector", &deadlocks)[..] else { panic!("one pattern") };
        assert!(again.all_told && again.hours == 24.0);
        again.times
    }
}

#[test]
fn each_one_of_the_day_until_the_newest_counts() {
    let mut reads = Reads::default();
    assert_eq!(reads.orders(&[0]), 1);
    assert_eq!(reads.orders(&[MINUTE, 2 * MINUTE]), 3, "two in the same hour are two");
    assert_eq!(reads.orders(&[24 * HOUR - 1]), 4);
    assert_eq!(reads.orders(&[24 * HOUR]), 4, "the first one is a day ago");
    // An archive can be read late, and then only the day until that moment counts.
    assert_eq!(reads.orders(&[3 * MINUTE]), 4);
}

#[test]
fn a_deadlock_counts_once_however_often_somebody_has_it() {
    let mut reads = Reads::default();
    reads.orders(&[0]);
    // The next read begins a little before the last one ended.
    assert_eq!(reads.orders(&[0, MINUTE]), 2);
    assert_eq!(reads.orders(&[MINUTE]), 2);
    // The server's own record says the time with more digits, names the sessions the other way round, and opens none.
    let precise = UtcInstant::parse(&at(MINUTE).as_str().replace(".000", "").replace('Z', ".0004567Z")).unwrap();
    let own = graph(&precise, [56, 55], &["shop.lines", "shop.orders"]);
    let [again] = &reads.read("server", &[(own, None)])[..] else { panic!("one pattern") };
    assert_eq!((again.times, &again.incidents), (2, &vec![incident(MINUTE), incident(0)]));
}

#[test]
fn other_sessions_at_the_same_time_are_another_deadlock_and_so_is_a_second_record_in_one_read() {
    let mut reads = Reads::default();
    let other = graph(&at(0), [57, 58], &["shop.lines", "shop.orders"]);
    let seen = reads.read("collector", &[(orders(&at(0)), None), (other, None), (orders(&at(0)), None)]);
    assert_eq!(seen[0].times, 3);
    assert_eq!(reads.read("collector", &[(orders(&at(0)), None)])[0].times, 3);
}

#[test]
fn other_tables_are_another_pattern_and_need_no_day_of_their_own() {
    let mut reads = Reads::default();
    let stock = |time| (graph(&at(time), [55, 56], &["shop.stock"]), None);
    reads.read("collector", &[stock(0)]);
    let seen = reads.read("collector", &[(orders(&at(HOUR)), None), stock(30 * HOUR)]);
    let times: Vec<_> = seen.iter().map(|seen| (seen.group.objects.join(", "), seen.times)).collect();
    assert_eq!(times, [("shop.lines, shop.orders".to_owned(), 1), ("shop.stock".to_owned(), 1)]);
}

#[test]
fn it_is_told_only_if_every_one_that_was_just_read_has_an_incident() {
    let mut reads = Reads::default();
    let told = |time| (orders(&at(time)), Some(incident(time)));
    let untold = |time| (orders(&at(time)), None);
    assert!(!reads.read("collector", &[told(0), untold(MINUTE)])[0].all_told);
    let next = &reads.read("collector", &[told(HOUR)])[0];
    assert!(next.all_told, "the read before has told of the other one");
    assert_eq!((next.times, &next.incidents), (3, &vec![incident(HOUR), incident(0)]));
}

#[test]
fn an_incident_goes_on_under_its_first_name() {
    let mut reads = Reads::default();
    reads.orders(&[0]);
    let again = &reads.read("collector", &[(orders(&at(0)), Some(incident(1)))])[0];
    assert_eq!(again.incidents, [incident(0)]);
}

#[test]
fn a_finding_links_the_newest_incidents_and_counts_all() {
    let times: Vec<_> = (0..30).map(|nth| nth * MINUTE).collect();
    let deadlocks: Vec<_> = times.iter().map(|&time| (orders(&at(time)), Some(incident(time)))).collect();
    let seen = &Reads::default().read("collector", &deadlocks)[0];
    assert_eq!((seen.times, seen.incidents.len()), (30, MOST_INCIDENTS));
    assert_eq!(seen.incidents[0], incident(29 * MINUTE));
}

#[test]
fn the_hours_to_read_reach_a_day_before_the_first_one() {
    let hours = |times: &[i64]| {
        let times: Vec<_> = times.iter().map(|&time| at(time)).collect();
        let window = hours_for_deadlocks(&times)?;
        let first = UtcHour::containing(&at(0));
        Some((window.iter().next()?.0 - first.0, window.before.0 - first.0))
    };
    assert_eq!(hours(&[]), None);
    assert_eq!(hours(&[HOUR + MINUTE]), Some((-23, 2)));
    assert_eq!(hours(&[5 * HOUR, HOUR]), Some((-23, 6)));
}

#[test]
fn an_incident_says_how_often_it_was_until_then() {
    let mut reads = Reads::default();
    reads.orders(&[0, MINUTE, 2 * MINUTE]);
    let group = orders(&at(0)).group();
    let until = |time| times_until(&reads.saved, &group, &at(time));
    assert_eq!([0, MINUTE, 2 * MINUTE, 24 * HOUR].map(until), [1, 2, 3, 2]);
}
