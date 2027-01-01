use super::*;
use crate::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    frozen_capture::{GroupSessionsRead, InstanceCapture, instance::InstanceHeader},
    instance,
    reads::{
        Flavor,
        capture::progress::test_support::UID,
        session::{Rec, Value},
    },
    thread_pool::MARIADB_THREAD_POOL_GROUPS,
};
use culprit_model::{Error, ErrorCode, SourceFailure};
use culprit_protocol::{CollectionSubject, SamplePayload};

const fn group(group: u32, queued: u64) -> MariadbThreadGroup {
    MariadbThreadGroup { group, active: 1, standby: 0, queued, stalled: true }
}

/// The session `id` of a pool with 4 groups, as the server lists it.
pub(crate) fn session(id: u64, running_ms: u64, sql: impl Into<Value>) -> Rec {
    Rec::from_values(vec![
        ("group_id", (id % 4).into()),
        ("session_id", id.to_string().into()),
        ("login", "report".into()),
        ("host", "10.0.0.7".into()),
        ("db", "shop".into()),
        ("application", "exporter".into()),
        ("state", "Sending data".into()),
        ("running_ms", running_ms.into()),
        ("query_id", (id + 1_000).to_string().into()),
        ("sql_text", sql.into()),
        ("is_cut", 0u64.into()),
    ])
}

fn read(id: u64, running_ms: u64) -> ThreadGroupSession {
    ThreadGroupSession::from_native(&session(id, running_ms, "SELECT 1")).unwrap()
}

fn said(sessions: &GroupSessions) -> String {
    sessions.details().iter().map(|message| message.render()).collect::<Vec<_>>().join(" ")
}

#[test]
fn the_three_that_ran_the_longest_are_named_with_everything_that_the_server_says_about_them() {
    let rows = [read(5, 10), read(9, 90_000), read(13, 2_000), read(17, 400), read(6, 500_000)];
    let coverage = StateSourceCoverage::collected(SOURCE.into(), 5);
    let running = Listed::of(rows.iter(), Some(&coverage)).in_group(1, &[2, 1]);
    let seen = |place| running.at(place, Some("first run")).map(|one| one.actor);
    let owner = |id: &str| ActivityWaitOwner::Session { id: id.into(), generation: Some("first run".into()) };
    let of = |id| DerivedActor::WaitOwner(owner(id));
    assert_eq!([0, 1, 2, 3].map(seen), [Some(of("9")), Some(of("13")), Some(of("17")), None]);
    let first = running.at(0, None).unwrap();
    let client = first.client.unwrap();
    let named = [&client.application, &client.user, &client.host].map(|name| name.as_deref().unwrap().to_owned());
    assert_eq!(named, ["exporter", "report", "10.0.0.7"]);
    assert_eq!((first.database.as_deref(), first.native_state.as_deref()), (Some("shop"), Some("Sending data")));
    let statement = first.statement.unwrap();
    assert_eq!((statement.row.as_deref(), statement.ran), (Some(rows[1].seen.session.as_str()), WhenItRan::Then));
    let text = said(&running);
    for part in ["Session 9 had run its statement for", "Session 17", "divides the ID of a session by thread_pool_size"]
    {
        assert!(text.contains(part), "{part}: {text}");
    }
}

#[test]
fn a_statement_is_kept_without_its_values() {
    let row = session(5, 10, "SELECT id FROM customers WHERE email = 'ada@example.com'");
    let kept = serde_json::to_string(&ThreadGroupSession::from_native(&row).unwrap()).unwrap();
    assert!(kept.contains("FROM customers WHERE email") && !kept.contains("example.com"), "{kept}");
    let cut = ThreadGroupSession::from_native(&row.with_fields(&[("is_cut", 1u64.into())])).unwrap();
    assert!(cut.statement.is_cut());
    let none = ThreadGroupSession::from_native(&session(5, 10, Value::Null)).unwrap();
    assert!(!none.statement.is_available());
}

#[test]
fn a_report_says_why_it_names_nobody() {
    let whole = StateSourceCoverage::collected(SOURCE.into(), 0);
    let in_group = |coverage| Listed::of([].iter(), coverage).in_group(1, &[1]);
    assert!(said(&in_group(Some(&whole))).contains("No session of this group ran a statement any more"));
    assert!(said(&in_group(None)).contains("the list of them is missing"));
    let denied = SourceFailure::of(&Error::new(ErrorCode::PermissionDenied, "denied"), &["PROCESS"]);
    let denied = StateSourceCoverage::unavailable(SOURCE.into(), denied, None);
    let text = said(&in_group(Some(&denied)));
    assert!(text.contains("the list of them is missing") && text.contains("PROCESS"), "{text}");
    let another = said(&Listed::of([].iter(), Some(&whole)).in_group(2, &[1]));
    assert!(another.contains("the 16 groups with the longest queues"), "{another}");
}

#[test]
fn a_saved_session_is_from_the_list_of_the_sessions_and_has_its_number() {
    let holds = |row: ThreadGroupSession, source: &str| {
        MysqlFact::<(), (), ()>::ThreadGroupSession(Box::new(row)).valid_sample_from(source)
    };
    let mut without_a_number = read(5, 10);
    without_a_number.seen.session = "0".into();
    assert!(holds(read(5, 10), SOURCE));
    assert!(!holds(read(5, 10), MARIADB_THREAD_POOL_GROUPS), "the groups are another list");
    assert!(!holds(without_a_number, SOURCE));
}

#[test]
fn a_capture_isnt_saved_with_a_session_of_a_group_that_works() {
    let member = instance::resource(Flavor::Mariadb, UID).unwrap();
    let subject = CollectionSubject::Shared { resource: member.clone() };
    let header = |row| {
        let owner = InstanceCapture {
            member: member.clone(),
            process_epoch: "observed-process".into(),
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
        };
        let groups = StateSourceCoverage::collected(MARIADB_THREAD_POOL_GROUPS.into(), 1);
        let coverage = StateSourceCoverage::collected(SOURCE.into(), 1);
        let running = GroupSessionsRead { sessions: vec![row], coverage };
        InstanceHeader::<MysqlCaptureDataset>::thread_pool(&subject, owner, &[group(1, 5)], groups, Some(&running))
    };
    assert_eq!(header(read(5, 10)).unwrap().snapshot.records, 2);
    assert!(header(read(6, 10)).is_err());
}

/// A byte too many would end the connection. So the statements are cut in the query, and not when the answer is there.
#[test]
fn the_largest_answer_stays_within_the_limit_of_the_read() {
    let letters = |most: usize| "\u{1F600}".repeat(most);
    let largest = session(u64::MAX - 1_000, u64::MAX, letters(MOST_LETTERS)).with_fields(&[
        ("login", letters(128).into()),
        ("host", letters(64).into()),
        ("db", letters(64).into()),
        ("application", letters(255).into()),
        ("state", letters(64).into()),
    ]);
    let bytes = MOST * largest.decoded_value_bytes();
    let budget = crate::reads::capture::thread_pool::budget();
    assert!(bytes <= budget.page_bytes as usize && 2 * bytes <= budget.total_bytes as usize, "{bytes}");
    assert!([true, false].map(query).iter().all(|sql| sql.contains(&format!("LEFT(s.INFO,{MOST_LETTERS})"))));
    let kept = ThreadGroupSession::from_native(&session(5, 10, letters(MOST_LETTERS))).unwrap();
    assert!(kept.is_valid());
}

/// Otherwise a server with many processors would be asked for hundreds of sessions while it stands still.
#[test]
fn only_the_groups_with_the_longest_queues_are_asked_about() {
    let working = MariadbThreadGroup { stalled: false, ..group(90, 1_000) };
    let without_a_queue = group(91, 0);
    let mut groups: Vec<_> = (0..40).map(|number| group(number, u64::from(number / 2) + 1)).collect();
    groups.extend([working, without_a_queue]);
    let first = asked(&groups);
    assert_eq!((first.len(), &first[..3]), (16, &[38, 39, 36][..]));
    assert_eq!(bound_groups(&first).unwrap().to_vec(), first);
    assert_eq!(bound_groups(&[7, 3]).unwrap()[..4], [7, 3, 3, 3]);
    assert!(asked(&[working, without_a_queue]).is_empty());
    assert_eq!(bound_groups(&[]), None);
    assert!([true, false].map(query).iter().all(|sql| sql.matches('?').count() == MOST_GROUPS));
}

#[test]
fn a_capture_has_each_session_once_and_only_of_groups_that_stand_still() {
    let coverage = |records| StateSourceCoverage::collected(SOURCE.into(), records);
    let fits = |rows: &[ThreadGroupSession], records| matches_population(&[group(1, 5)], rows, &coverage(records));
    assert!(fits(&[read(5, 10), read(9, 10)], 2) && fits(&[], 0));
    assert!(!fits(&[read(5, 10)], 2), "the coverage counts another row");
    assert!(!fits(&[read(5, 10), read(5, 10)], 2), "one session twice");
    assert!(!fits(&[read(6, 10)], 1), "nobody asked about its group");
    assert!(!matches_population(&[], &[], &coverage(0)), "nobody asks if every group works");
    assert!(ThreadGroupSession::from_native(&session(0, 10, "SELECT 1")).is_err());
}
