use super::{super::take, *};
use culprit_model::{Digest, LocalizedText};
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

const MIDNIGHT: i64 = 20_000 * 86_400;
const MINUTE: i64 = 60;
const HOUR: i64 = 3_600;

fn at(second: i64) -> UtcInstant {
    UtcInstant::parse(&culprit_model::format::iso_from_epoch((MIDNIGHT + second) as f64)).unwrap()
}

/// A page that all databases of the server share.
fn page(id: &str) -> SharedThing {
    let name = format!("page {id}");
    SharedThing {
        subject: CauseSubject::Shared { resource: name.clone() },
        name: LocalizedText::engine(name),
        about: None,
        advice: None,
        of_the_server: true,
    }
}

fn crowd(thing: SharedThing, applications: &[(&str, u32)]) -> SeenCrowd {
    SeenCrowd {
        thing,
        sessions: applications.iter().map(|(_, sessions)| sessions).sum(),
        applications: applications.iter().map(|&(name, sessions)| (name.to_owned(), sessions)).collect(),
    }
}

/// The polls that one collector saves, of one or several databases.
#[derive(Default)]
struct Polls {
    saved: Vec<HourPage>,
    server: Option<&'static str>,
    started: Option<&'static str>,
}

impl Polls {
    fn see(&mut self, database: &str, second: i64, crowds: &[SeenCrowd]) -> Vec<RepeatedWait> {
        let read = ReadInterval {
            scope: format!("database {database}"),
            source: format!("poll of {database}"),
            query_ids: QueryIdGeneration::InTarget,
            recording: IntervalRecording::Throughout,
            read_at: at(second),
            input: Digest::sha256(format!("{database} {second}").as_bytes()),
        };
        let seen = see_crowds(&read, self.server, &at(second), self.started, crowds, &self.saved).unwrap();
        for page in seen.pages {
            assert!(page.is_valid(), "{page:?}");
            let same = |known: &&mut HourPage| {
                (&known.scope, &known.source, known.hour) == (&page.scope, &page.source, page.hour)
            };
            match self.saved.iter_mut().find(same) {
                Some(known) => {
                    take(known, page);
                }
                None => self.saved.push(page),
            }
        }
        seen.new_hours
    }

    fn web(&mut self, second: i64, sessions: u32) -> Vec<RepeatedWait> {
        self.see("shop", second, &[crowd(page("1"), &[("web", sessions)])])
    }
}

fn hours(seen: &[RepeatedWait]) -> Vec<(u16, u32)> {
    seen.iter().map(|seen| (seen.hours, seen.most_at_once)).collect()
}

#[test]
fn each_hour_counts_once_and_is_said_once() {
    let mut polls = Polls::default();
    assert_eq!(hours(&polls.web(0, 7)), [(1, 7)]);
    assert!(polls.web(MINUTE, 9).is_empty(), "this hour was counted a minute ago");
    assert_eq!(hours(&polls.web(HOUR, 5)), [(2, 9)], "the most of all these hours");
    assert_eq!(hours(&polls.web(5 * HOUR, 5)), [(3, 9)]);
    assert_eq!(hours(&polls.web(23 * HOUR, 5)), [(4, 9)]);
    assert_eq!(hours(&polls.web(24 * HOUR, 5)), [(4, 5)], "the first hour is a day ago");
    assert!(polls.see("shop", 25 * HOUR, &[]).is_empty());
}

#[test]
fn the_same_poll_again_says_the_same() {
    let mut polls = Polls::default();
    polls.web(0, 7);
    let first = polls.web(HOUR, 6);
    assert_eq!(polls.web(HOUR, 6), first);
    assert_eq!(hours(&first), [(2, 7)]);
}

#[test]
fn databases_of_one_server_count_the_hours_of_what_they_share_together() {
    let see = |server, thing: &SharedThing| {
        let mut polls = Polls { server, ..Polls::default() };
        let times = [("shop", 0), ("stock", MINUTE), ("stock", HOUR), ("mail", 2 * HOUR)];
        times.map(|(database, second)| {
            polls.see(database, second, &[crowd(thing.clone(), &[("web", 5)])]).first().map(|seen| seen.hours)
        })
    };
    let shared = page("1");
    assert_eq!(see(Some("server 1"), &shared), [Some(1), None, Some(2), Some(3)]);
    assert_eq!(see(None, &shared), [Some(1), Some(1), Some(2), Some(1)], "nobody knows that it's one server");
    let own = SharedThing { of_the_server: false, ..shared };
    assert_eq!(see(Some("server 1"), &own), [Some(1), Some(1), Some(2), Some(1)], "each has its own page 1");
}

#[test]
fn things_are_counted_apart_and_a_restart_starts_over() {
    let mut polls = Polls { started: Some("monday"), ..Polls::default() };
    let both = [crowd(page("1"), &[("web", 5)]), crowd(page("2"), &[("web", 6)])];
    assert_eq!(hours(&polls.see("shop", 0, &both)), [(1, 5), (1, 6)]);
    assert_eq!(hours(&polls.see("shop", MINUTE, &[crowd(page("3"), &[("web", 8)])])), [(1, 8)]);
    assert_eq!(hours(&polls.web(HOUR, 5)), [(2, 5)]);
    polls.started = Some("tuesday");
    assert_eq!(hours(&polls.web(2 * HOUR, 5)), [(1, 5)], "a page number can mean another page now");
}

#[test]
fn an_application_is_named_if_most_sessions_were_its_in_most_hours() {
    let mut polls = Polls::default();
    let mut see = |hour, applications: &[(&str, u32)]| {
        polls.see("shop", hour * HOUR, &[crowd(page("1"), applications)]).remove(0).mostly
    };
    let web = |hours| Some(("web".to_owned(), hours));
    assert_eq!(see(0, &[("web", 6), ("job", 1)]), web(1));
    assert_eq!(see(1, &[("web", 3), ("job", 3)]), None, "neither had more than half");
    assert_eq!(see(2, &[("web", 6), ("job", 1)]), web(2));
    assert_eq!(see(3, &[("job", 9)]), None, "half of the hours aren't most of them");
    let mut unnamed = crowd(page("2"), &[]);
    unnamed.sessions = 8;
    assert_eq!(polls.see("shop", 0, &[unnamed])[0].mostly, None, "the server named none");
}
