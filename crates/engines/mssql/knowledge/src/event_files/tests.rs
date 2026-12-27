use super::*;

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
