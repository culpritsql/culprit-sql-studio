use super::*;
use crate::row::{NativeRow, Val};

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
