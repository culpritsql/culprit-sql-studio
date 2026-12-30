use super::{ArrivedInterval, WindowArrival, decode};
use crate::analytical::evidence::CountedWindow;
use culprit_model::{UtcInstant, plan::digest};
use culprit_protocol::{
    IncidentDatabaseSelector, PublishedResourceSelector, PublishedResourceWindow, WarehouseWindowGap,
    WarehouseWindowQuery, WarehouseWindowView,
};
use serde_json::json;

fn at(time: &str) -> UtcInstant {
    UtcInstant::parse(&format!("2026-12-26T{time}Z")).unwrap()
}

/// The window from `from` until `until`, asked for at `now`.
fn asked(from: &str, until: &str, now: &str) -> WarehouseWindowQuery {
    let id = digest(b"orders");
    WarehouseWindowQuery {
        resource: PublishedResourceSelector {
            namespace_id: id.clone(),
            database: IncidentDatabaseSelector::from_key(&id).unwrap(),
        },
        window: PublishedResourceWindow { from: at(from).canonical(), until: at(until).canonical() },
        as_of: at(now).canonical(),
        view: WarehouseWindowView::PublishedAnswers,
        page_rows: 1,
        after: None,
    }
}

/// Hours of query history up to `last`, the newest first. Each took so many minutes to arrive.
fn hours(last: u32, minutes: &[u32]) -> Vec<ArrivedInterval> {
    let hour = |hour: u32| at(&format!("{hour:02}:00:00"));
    let newest_first = minutes.iter().zip((0..=last).rev());
    newest_first
        .map(|(minutes, until)| ArrivedInterval {
            from: hour(until - 1),
            until: hour(until),
            arrived: at(&format!("{:02}:{:02}:20", until + minutes / 60, minutes % 60)),
        })
        .collect()
}

const LOOKED: Option<CountedWindow> = Some(CountedWindow { cases: 0, analyses: 1, own: 1, unread: 0 });
const NOBODY: Option<CountedWindow> = Some(CountedWindow { cases: 0, analyses: 0, own: 0, unread: 0 });

/// Until when the history goes, when the next part usually comes, and whether that has passed.
fn history(arrival: &WindowArrival, request: &WarehouseWindowQuery) -> Option<(String, Option<String>, bool)> {
    let gaps = arrival.gaps(request, LOOKED).unwrap();
    assert!(gaps.len() <= 1, "{gaps:?}");
    gaps.into_iter().next().map(|gap| match gap {
        WarehouseWindowGap::HistoryNotArrived { until, expected_by, is_late } => {
            (until.canonical(), expected_by.map(|time| time.canonical()), is_late)
        }
        other => panic!("{other:?}"),
    })
}

#[test]
fn an_hour_that_just_ended_says_when_its_history_usually_arrives() {
    let regular = [5, 6, 4, 5, 72, 5, 6, 5, 4, 5];
    let arrival = WindowArrival { history: hours(11, &regular), ..Default::default() };
    let expected = |time: &str, is_late| Some((at("11:00:00").canonical(), Some(at(time).canonical()), is_late));
    let soon = history(&arrival, &asked("11:00:00", "12:00:00", "12:02:00"));
    assert_eq!(soon, expected("12:07:00", false), "one hour that was held up doesn't change what is usual");
    let late = history(&arrival, &asked("11:00:00", "12:00:00", "12:07:00"));
    assert_eq!(late, expected("12:07:00", true));
    let within = history(&arrival, &asked("11:20:00", "11:40:00", "12:02:00"));
    assert_eq!(within, soon, "a part of an hour waits for the whole one");
}

#[test]
fn nobody_waits_for_history_that_is_there_or_not_over_or_not_collected() {
    let arrival = WindowArrival { history: hours(11, &[5, 6, 4]), ..Default::default() };
    assert_eq!(history(&arrival, &asked("10:00:00", "11:00:00", "12:02:00")), None, "it is there");
    assert_eq!(history(&arrival, &asked("11:00:00", "11:30:00", "11:31:00")), None, "the hour isn't over");
    assert_eq!(history(&WindowArrival::default(), &asked("11:00:00", "12:00:00", "12:02:00")), None);
}

#[test]
fn three_closed_intervals_are_enough_to_estimate_when_to_check_again() {
    let arrival = WindowArrival { history: hours(11, &[5, 6, 4]), ..Default::default() };
    let gap = history(&arrival, &asked("11:00:00", "12:00:00", "12:02:00"));
    assert_eq!(gap, Some((at("11:00:00").canonical(), Some(at("12:07:00").canonical()), false)));
}

#[test]
fn two_hours_of_history_say_nothing_about_what_is_usual() {
    let arrival = WindowArrival { history: hours(11, &[5, 6]), ..Default::default() };
    let gap = history(&arrival, &asked("11:00:00", "12:00:00", "12:30:00"));
    assert_eq!(gap, Some((at("11:00:00").canonical(), None, false)));
}

#[test]
fn a_window_without_an_analysis_says_whether_something_is_still_to_come() {
    let request = asked("11:00:00", "12:00:00", "12:02:00");
    let said = |arrival: WindowArrival| {
        // An analysis of its server doesn't make up for the missing one of the database.
        let its_server = Some(CountedWindow { cases: 2, analyses: 3, own: 0, unread: 0 });
        let [gap, same] = [NOBODY, its_server].map(|counted| {
            let gaps = arrival.gaps(&request, counted).unwrap();
            let [gap] = <[_; 1]>::try_from(gaps).unwrap();
            gap
        });
        assert_eq!(format!("{gap:?}"), format!("{same:?}"));
        gap
    };
    let newest = |time: &str| WindowArrival { collected_until: Some(at(time)), ..Default::default() };
    let collected = WindowArrival { captures: 3, ..newest("11:58:00") };
    assert!(matches!(said(collected), WarehouseWindowGap::DataWithoutAnalysis));
    let stopped = said(newest("10:41:00"));
    assert!(matches!(stopped, WarehouseWindowGap::DataEndsEarlier { until } if until == at("10:41:00")));
    assert!(matches!(said(newest("12:00:00")), WarehouseWindowGap::NoPublishedAnalyses), "nothing more is expected");
    assert!(matches!(said(WindowArrival::default()), WarehouseWindowGap::NoPublishedAnalyses));
}

#[test]
fn only_a_read_that_answers_from_analyses_speaks_about_them() {
    let request = asked("11:00:00", "12:00:00", "12:02:00");
    let arrival = WindowArrival { unanalyzed_intervals: 2, captures: 3, ..Default::default() };
    assert!(arrival.gaps(&request, None).unwrap().is_empty());
    let counted = Some(CountedWindow { cases: 0, analyses: 4, own: 4, unread: 1 });
    let gaps = arrival.gaps(&request, counted).unwrap();
    assert!(matches!(
        gaps[..],
        [WarehouseWindowGap::UnreadAnalyses { analyses: 1 }, WarehouseWindowGap::UnanalyzedIntervals { intervals: 2 }]
    ));
}

/// One damaged publication must not take away what the others say about the next one.
#[test]
fn an_interval_that_cannot_be_read_is_counted_and_the_others_still_say_what_is_usual() {
    let hour = |from: &str, until: &str| json!([from, until, "2026-12-26T11:05:20Z"]).to_string();
    let good = hour("2026-12-26T09:00:00Z", "2026-12-26T10:00:00Z");
    let backwards = hour("2026-12-26T11:00:00Z", "2026-12-26T10:00:00Z");
    let without_start = json!([null, "2026-12-26T11:00:00Z", "2026-12-26T11:06:20Z"]).to_string();
    let held = json!([good, backwards, without_start, backwards, "no list"]).to_string();
    let arrival = decode(&[json!(0), json!(3), json!(""), json!(held)]).unwrap();
    assert_eq!(arrival.history.len(), 1);
    let told = arrival.damaged.told().unwrap();
    let at = |time: Option<&str>| time.map(|time| UtcInstant::parse(time).unwrap());
    assert_eq!(told.rows, 3, "the same one twice counts once");
    assert_eq!(at(told.from.as_deref()), at(Some("2026-12-26T11:05:20Z")));
    assert_eq!(at(told.until.as_deref()), at(Some("2026-12-26T11:06:20Z")));
}

/// As both warehouses send it: the intervals are a list of texts, and each text is a list of three.
#[test]
fn the_row_of_a_warehouse_is_read_strictly() {
    let hour = |from: &str, until: &str| json!([from, until, "2026-12-26T11:05:20.123456789Z"]).to_string();
    let row = |newest: &str, held: &[String]| vec![json!(1), json!(2), json!(newest), json!(json!(held).to_string())];
    let older = hour("2026-12-26T09:00:00.0000000Z", "2026-12-26T10:00:00.0000000Z");
    let newer = hour("2026-12-26T10:00:00.0000000Z", "2026-12-26T11:00:00.0000000Z");
    let arrival = decode(&row("2026-12-26T11:14:34.8364837Z", &[older, newer])).unwrap();
    assert_eq!((arrival.unanalyzed_intervals, arrival.captures), (1, 2));
    assert_eq!(arrival.history[0].until, at("11:00:00"), "the newest first, however they were sent");
    assert_eq!(decode(&row("", &[])).unwrap().collected_until, None);
    assert!(decode(&row("yesterday", &[])).is_err());
    assert!(decode(&row("", &vec![hour("2026-12-26T09:00:00Z", "2026-12-26T10:00:00Z"); 25])).is_err());
    assert!(decode(&row("", &[])[..3]).is_err());
}
