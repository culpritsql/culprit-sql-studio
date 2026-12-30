use super::*;
use crate::{
    capture_recipes::{CaptureLimit, DECLARED},
    deadlock_history::reads::system_health,
    native_failures,
    row::{NativeRow, Val},
};
use culprit_protocol::CollectionBudget;

#[test]
fn whatever_the_texts_are_made_of_they_fit_with_their_files_into_one_answer() {
    let (answer, events) = (1024 * 1024, 129);
    let path = "漢".repeat(260);
    for character in ["x", "ä", "漢", "🙂"] {
        let units = text_bytes(answer, events) as usize / 2;
        let text = character.repeat(units / character.encode_utf16().count());
        let row = NativeRow::new((0..events).flat_map(|event| {
            let its_text = if event == 0 { Val::Text(text.clone()) } else { Val::Null };
            let path = || Val::Text(path.clone());
            [
                ("a", path()),
                ("b", path()),
                ("c", path()),
                ("at", Val::Text("2".repeat(40))),
                ("n", Val::Int(1)),
                ("text", its_text),
            ]
        }));
        let sent = row.value_bytes();
        assert!(sent <= answer as usize, "{character}: {sent}");
        assert!(sent > answer as usize / 3, "{character}: {sent}");
    }
    assert_eq!(text_bytes(1024, events), 0, "an answer without room for the files has none for a text");
}

#[test]
fn a_file_is_found_by_its_name_alone_or_by_its_full_path() {
    for (path, folder, name) in [
        ("system_health.xel", "", "system_health_*.xel"),
        ("/var/opt/mssql/log/system_health.xel", "/var/opt/mssql/log/", "system_health_*.xel"),
        (r"C:\SQL logs\health's events.XEL", r"C:\SQL logs\", "health's events_*.XEL"),
        (r"\\server\share\health.xel", r"\\server\share\", "health_*.xel"),
    ] {
        assert_eq!(folder_and_name(&configured_pattern(path).unwrap()), (folder, name), "{path}");
    }
    for path in [
        "../system_health.xel",
        "log/system_health.xel",
        r"log\system_health.xel",
        "C:system_health.xel",
        "/logs/*.xel",
        "/logs/health?.xel",
        "https://account.blob.core.windows.net/container/health.xel",
        "/logs/health.xel?sig=private-canary",
        "system_health",
        "/logs/health.txt",
        "/logs/.xel",
        ".xel",
    ] {
        assert_eq!(configured_pattern(path).unwrap_err().code, ErrorCode::Unsupported, "{path}");
    }
}

/// Somebody can have changed how long the session collects before it writes. Then an answer must not count that time as
/// read. A value of 0 has no limit, and nobody can wait for that.
#[test]
fn the_session_says_how_late_its_events_can_come() {
    let day = 24 * 3_600_000;
    for (milliseconds, seconds) in [(120_000, 180), (1_000, 180), (600_000, 660), (0, 3_600), (day, 3_600), (-1, 3_600)]
    {
        let log = Log::configured("system_health.xel", milliseconds).unwrap();
        assert_eq!(log.written_after.num_seconds(), seconds, "{milliseconds}");
    }
}

/// A collector allows 8 MiB for one answer, and the read of the deadlocks has as much for all of them. So its first answer ended
/// each read, however small it was, and the newest deadlock of a storm came half an hour late.
#[test]
fn each_read_of_the_files_has_room_for_more_than_one_step() {
    let mut checked = Vec::new();
    for read in DECLARED.iter().filter(|read| read.statements().contains(&walk::files_sql())) {
        let (CaptureLimit::Source(bound) | CaptureLimit::Inclusive(bound) | CaptureLimit::List(bound)) = read.limit;
        let budget = bound(&CollectionBudget::ordinary_read());
        let limits = match read.id {
            "mssql.native-failures" => native_failures::reads::Room::of(&budget).limits(),
            "mssql.system-health-deadlocks" => system_health::room(&budget).limits(),
            other => panic!("{other} reads the files, too. What may its steps take?"),
        };
        assert!(limits.least_steps() >= walk::LEAST_ANSWERS, "{}: {limits:?}", read.id);
        checked.push(read.id);
    }
    assert_eq!(checked.len(), 2, "{checked:?}");
    let for_a_person = system_health::room_for_a_person(50).limits();
    assert!(for_a_person.least_steps() >= walk::LEAST_ANSWERS, "{for_a_person:?}");
}
