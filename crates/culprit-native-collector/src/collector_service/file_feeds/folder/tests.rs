use super::super::{
    Assignments, COLLECTION, collection_key,
    fixture::{Fixture, line, line_at, position},
};
use super::*;
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::{CollectionManifest, SourceObservation};
use culprit_model::coverage::UnreadFiles;
use std::io::Write;

const NONE: UnreadFiles =
    UnreadFiles { earlier_run: 0, without_zone: 0, unreadable: 0, lost: false, older_files: false };

fn append(fixture: &Fixture, name: &str, text: &str) {
    let path = fixture.path("log").join(name);
    fs::OpenOptions::new().create(true).append(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
}

/// The number of failures, what was left out, and where the next read begins.
fn said(manifest: &CollectionManifest) -> (u64, UnreadFiles, FileFeedPosition) {
    let snapshot = manifest.description.as_ref().unwrap().observation.snapshot().unwrap();
    let [coverage] = snapshot.sources.as_slice() else { panic!("one log") };
    let left_out = match coverage.unread_log.as_deref() {
        None => NONE,
        Some(culprit_model::coverage::UnreadLog::Files(files)) => *files,
        Some(other) => panic!("{other:?}"),
    };
    (manifest.files[0].rows.into(), left_out, position(manifest))
}

async fn read(fixture: &Fixture, outbox: &mut Outbox) -> (u64, UnreadFiles, FileFeedPosition) {
    said(&fixture.capture(outbox).await.unwrap())
}

async fn waits(fixture: &Fixture, outbox: &mut Outbox) {
    let error = fixture.capture(outbox).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceNotReady);
}

/// The names say nothing about the order: the times of the first records do.
#[tokio::test]
async fn a_file_is_read_to_its_end_before_the_one_that_the_server_began_after_it() {
    let fixture = Fixture::in_folder("server-*.json");
    let mut outbox = fixture.outbox().await;
    append(&fixture, "server-a.json", &line_at("53200", "2026-11-28 02:00:00.500 UTC"));
    append(&fixture, "server-z.json", &line_at("53200", "2026-11-28 01:30:00.000 UTC"));
    append(&fixture, "other.json", &line_at("53200", "2026-11-28 03:00:00.000 UTC"));
    append(&fixture, "server-empty.json", "");
    let (rows, left_out, first) = read(&fixture, &mut outbox).await;
    assert_eq!((rows, left_out), (1, UnreadFiles { older_files: true, ..NONE }));
    assert_eq!((first.segment, first.sealed), (0, false));

    append(&fixture, "server-a.json", &line_at("40001", "2026-11-28 02:10:00.000 UTC"));
    append(&fixture, "server-b.json", &line_at("53300", "2026-11-28 02:20:00.000 UTC"));
    append(&fixture, "server-0.json", &line_at("53300", "2026-11-28 02:30:00.000 UTC"));
    let (rows, left_out, end) = read(&fixture, &mut outbox).await;
    assert_eq!((rows, left_out, &end.file_id, end.sealed), (1, NONE, &first.file_id, true));
    // The server may delete a file that was read to its end.
    fs::remove_file(fixture.path("log").join("server-a.json")).unwrap();
    for (segment, sealed, time) in [(1, true, "02:20"), (2, false, "02:30")] {
        let (rows, left_out, end) = read(&fixture, &mut outbox).await;
        assert_eq!((rows, left_out, end.segment, end.sealed), (1, NONE, segment, sealed));
        assert!(end.began.unwrap().contains(time));
    }
    assert_eq!(read(&fixture, &mut outbox).await.0, 0, "nothing new");
}

#[tokio::test]
async fn what_nobody_can_place_or_read_is_left_out_and_said() {
    let fixture = Fixture::in_folder("*.json");
    let mut outbox = fixture.outbox().await;
    let whole = line("53200");
    append(&fixture, "a.json", &line_at("53200", "2026-11-28 00:59:59.999 UTC"));
    append(&fixture, "a.json", &line_at("53200", "2026-11-28 02:00:00.000 CET"));
    append(&fixture, "a.json", "{broken}\n");
    append(&fixture, "a.json", &line_at(&"x".repeat(300 * 1024), "2026-11-28 02:00:00.000 UTC"));
    append(&fixture, "a.json", &format!("{whole}{}", &whole[..20]));
    let (rows, left_out, end) = read(&fixture, &mut outbox).await;
    let expected = UnreadFiles { earlier_run: 1, without_zone: 1, unreadable: 2, ..NONE };
    assert_eq!((rows, left_out), (1, expected));
    waits(&fixture, &mut outbox).await;
    append(&fixture, "a.json", &whole[20..]);
    let (rows, left_out, next) = read(&fixture, &mut outbox).await;
    assert_eq!((rows, left_out), (1, NONE));
    assert_eq!(next.offset, end.offset + whole.len() as u64);
}

#[tokio::test]
async fn a_file_that_goes_or_is_overwritten_before_its_end_is_said_once() {
    let fixture = Fixture::in_folder("*.json");
    let mut outbox = fixture.outbox().await;
    append(&fixture, "a.json", &line("53200"));
    assert_eq!(read(&fixture, &mut outbox).await.0, 1);
    let lost = UnreadFiles { lost: true, ..NONE };

    let later = line_at("53300", "2026-11-28 03:00:00.000 UTC");
    fs::write(fixture.path("log").join("a.json"), &later).unwrap();
    let (rows, left_out, end) = read(&fixture, &mut outbox).await;
    assert_eq!((rows, left_out, end.segment, end.sealed), (0, lost, 0, true));
    let (rows, left_out, end) = read(&fixture, &mut outbox).await;
    assert_eq!((rows, left_out, end.segment), (1, NONE, 1));

    fs::remove_file(fixture.path("log").join("a.json")).unwrap();
    assert_eq!(read(&fixture, &mut outbox).await.1, lost);
    waits(&fixture, &mut outbox).await;
    // It has begun before the one that is gone, so somebody has put an old file back.
    append(&fixture, "old.json", &line("53300"));
    waits(&fixture, &mut outbox).await;
    append(&fixture, "b.json", &line_at("53300", "2026-11-28 04:00:00.000 UTC"));
    let (rows, _, end) = read(&fixture, &mut outbox).await;
    assert_eq!((rows, end.segment), (1, 2));
}

/// Nobody knows where such an entry ends, so the rest of its file can't be told from what it holds.
#[tokio::test]
async fn an_entry_that_is_longer_than_a_read_ends_its_file() {
    let mut fixture = Fixture::in_folder("*.json");
    fixture.request.budget.total_bytes = 64 * 1024;
    fixture.request.budget.page_bytes = 64 * 1024;
    fixture.request.budget.max_sql_bytes = 64 * 1024;
    fixture.request.budget.max_plan_bytes = 64 * 1024;
    let mut outbox = fixture.outbox().await;
    append(&fixture, "a.json", &line_at(&"x".repeat(100 * 1024), "2026-11-28 02:00:00.000 UTC"));
    append(&fixture, "a.json", &line("53200"));
    let (rows, left_out, end) = read(&fixture, &mut outbox).await;
    assert_eq!((rows, left_out, end.offset, end.sealed), (0, UnreadFiles { lost: true, ..NONE }, 0, true));
    append(&fixture, "b.json", &line_at("53300", "2026-11-28 03:00:00.000 UTC"));
    assert_eq!(read(&fixture, &mut outbox).await.0, 1);
}

/// Nobody polls a whole server by itself, so the read of its state has to say it.
#[tokio::test]
async fn a_read_of_the_servers_state_says_when_it_started_as_a_poll_does() {
    let fixture = Fixture::in_folder("*.json");
    append(&fixture, "a.json", &line("53200"));
    let mut answer = fixture.capture(&mut fixture.outbox().await).await.unwrap();
    let key = collection_key("route", &fixture.request.subject, COLLECTION).unwrap();
    let assignments = Assignments { feeds: [(key, fixture.feed.clone())].into(), ..Assignments::default() };
    let known = || assignments.starts.lock().unwrap().get("route").cloned();
    assignments.heard("route", &answer);
    assert_eq!(known(), None, "a log doesn't know it");

    let source = answer.description.as_mut().unwrap();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("no state") };
    snapshot.sources[0] = snapshot.sources[0].clone().with_server_start(fixture.started_at.clone());
    assignments.heard("route", &answer);
    assert_eq!(known(), fixture.started_at);
}

#[tokio::test]
async fn the_log_waits_until_the_server_has_said_when_it_started() {
    let mut fixture = Fixture::in_folder("*.json");
    let mut outbox = fixture.outbox().await;
    append(&fixture, "a.json", &line("53200"));
    let known = fixture.started_at.take();
    waits(&fixture, &mut outbox).await;
    fixture.started_at = known;
    let manifest = fixture.capture(&mut outbox).await.unwrap();
    let partition = &manifest.description.as_ref().unwrap().partition;
    assert_eq!(partition.native_epoch(), fixture.started_at.as_ref().map(|at| at.as_str()));
}

#[test]
fn a_folder_without_a_file_of_this_log_is_no_empty_log() {
    let fixture = Fixture::in_folder("*.json");
    append(&fixture, "a.json", "this is no log\n");
    let error = fixture.read().unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
}

#[cfg(unix)]
#[test]
fn a_link_leads_only_to_a_file_of_the_same_folder() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::in_folder("current*");
    let log = fixture.path("log");
    fs::write(fixture.path("outside.json"), line("53200")).unwrap();
    fs::create_dir(log.join("deeper")).unwrap();
    fs::write(log.join("deeper/inside.json"), line("53200")).unwrap();
    symlink(fixture.path("outside.json"), log.join("current-outside")).unwrap();
    symlink("../outside.json", log.join("current-above")).unwrap();
    symlink("deeper/inside.json", log.join("current-deeper")).unwrap();
    symlink("deeper", log.join("current-folder")).unwrap();
    symlink("current-above", log.join("current-chain")).unwrap();
    fs::create_dir(log.join("current-directory")).unwrap();
    assert!(fixture.read().is_err(), "none of them is a file of this folder");
    append(&fixture, "server.json", &line("53200"));
    symlink("server.json", log.join("current")).unwrap();
    symlink(log.join("server.json"), log.join("current-whole-path")).unwrap();
    let (source, rows) = fixture.read().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(source.observation.snapshot().unwrap().sources[0].unread_log.is_none(), "it's one file");
}

#[test]
fn the_folder_and_the_names_can_t_lead_anywhere_else() {
    let folder = |path: &str, names: &str| LogFiles::Folder(LogFolder { path: path.into(), names: names.into() });
    assert!(folder("/var/log/postgresql", "postgresql-*.json").is_valid());
    for (path, names) in [
        ("var/log", "*.json"),
        ("/var/log/../secret", "*.json"),
        ("/", "*"),
        ("/var/log", ""),
        ("/var/log", ".."),
        ("/var/log", "../*.json"),
        ("/var/log", "/etc/*"),
        ("/var/log", "deeper/*.json"),
        ("/var/log", "deeper\\*.json"),
    ] {
        assert!(!folder(path, names).is_valid(), "{path} {names}");
    }
    let matching = |pattern: &str| ["a.json", "ab.json", "a.csv", "xa.json"].map(|name| matches(pattern, name));
    assert_eq!(matching("a.json"), [true, false, false, false]);
    assert_eq!(matching("a*.json"), [true, true, false, false]);
    assert_eq!(matching("*"), [true; 4]);
    assert_eq!(matching("*a*"), [true; 4]);
    assert_eq!(matching("*b*o*"), [false, true, false, false]);
    assert!(!matches("ab*ba", "aba"), "both ends can't share a letter");
}
