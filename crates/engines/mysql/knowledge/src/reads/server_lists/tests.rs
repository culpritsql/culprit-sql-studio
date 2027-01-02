use super::*;
use crate::{
    lock_capture::RowLockList,
    reads::{DECLARED, capture::recipes::Server, native::activity::client_waits::STATES_SQL},
};
use std::{fs, path::Path};

const REFUSING: &str = "9.7.4";

fn refused_with(words: &str) -> Error {
    let code = Some(DatabaseCode::Number(CANNOT_SHOW));
    Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, code).with_message(words)
}

/// What the statement asks while the Performance Schema is on.
fn without_its_own_lists(sql: &str) -> String {
    let columns = "trx_id, trx_mysql_thread_id, trx_state, trx_requested_lock_id, trx_started, trx_wait_started,
    trx_isolation_level, trx_rows_locked, trx_rows_modified";
    sql.replace(&or_its_own(SESSIONS, "ID,USER,HOST,DB,COMMAND,TIME,STATE,INFO"), "")
        .replace(&or_its_own(&format!("information_schema.{TRANSACTIONS}"), columns), "")
}

fn names_a_list(sql: &str) -> bool {
    let sql = sql.to_ascii_lowercase();
    ["information_schema.processlist", "innodb_trx", "show full processlist"].iter().any(|list| sql.contains(list))
}

/// The collector keeps no reader from one poll to the next, and a scan asks again too.
#[test]
fn a_reader_goes_on_without_the_lists_until_it_is_time_to_ask_again() {
    let (began, sql) = (Instant::now(), "SELECT COUNT(*) FROM information_schema.PROCESSLIST");
    let after = |seconds| began + Duration::from_secs(seconds);
    let refused = refused_with("Cannot convert string '\\xF0\\x9F\\x98\\x80' from utf8mb4 to utf8mb3");
    let mut lists = ServerLists::default();
    assert_eq!(lists.form(sql, began), sql);
    for another in [
        Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, Some(DatabaseCode::Number(1146))),
        Error::new(ErrorCode::Timeout, "late"),
    ] {
        assert_eq!(lists.other_form(sql, &another, began), None);
    }
    assert_eq!(lists.other_form("SELECT 1", &refused, began), None, "it has no other form");
    assert!(!lists.are_refused());

    let other = lists.other_form(sql, &refused, began).unwrap();
    assert!(lists.are_refused() && other.contains("performance_schema.processlist"));
    assert_eq!(lists.other_form(&other, &refused, began), None, "nobody is left to ask");
    assert_eq!(lists.form(sql, after(59)), other);
    assert_eq!(lists.form("SELECT 1", after(61)), "SELECT 1");
    assert!(lists.are_refused(), "only a statement about the lists finds out");
    assert_eq!(lists.form(sql, after(61)), sql);
    assert!(!lists.are_refused());
    assert_eq!(lists.other_form(sql, &refused, after(61)).as_deref(), Some(other.as_str()), "refused once more");
}

#[test]
fn a_refusal_names_the_session_if_somebody_knows_it() {
    for is_cut in [false, true] {
        for (session, named) in [(Some(75), "because session 75 was running"), (None, "because somebody was running")] {
            let refusal = unshown(session, is_cut);
            assert!(refusal.is_worded(), "{refusal:?}");
            let said = refusal.message().render();
            assert!(said.contains(named), "{said}");
            assert_eq!(said.contains("1 MB"), is_cut, "{said}");
        }
    }
}

#[test]
fn the_characters_that_the_server_could_not_show_stay_with_its_error() {
    let said = without_the_text(refused_with("Cannot convert string 'MARKED' from utf8mb4 to utf8mb3"));
    assert!(cannot_show_a_statement(&said) && !format!("{said:?} {said}").contains("MARKED"), "{said:?}");
    assert!(said.message.starts_with("MySQL refused its list of the sessions"), "{said}");
    let other = Error::new(ErrorCode::Timeout, "late");
    assert_eq!(without_the_text(other.clone()).message, other.message);
}

#[test]
fn a_list_gets_a_name_only_if_the_statement_gives_it_none() {
    let of = |sql: &str| instead_of(sql).unwrap();
    let list = sessions();
    assert_eq!(
        of("SELECT 1 FROM information_schema.PROCESSLIST WHERE ID=7"),
        format!("SELECT 1 FROM {list} known WHERE ID=7")
    );
    assert_eq!(
        of("SELECT 1 FROM information_schema.PROCESSLIST p WHERE p.ID=7"),
        format!("SELECT 1 FROM {list} p WHERE p.ID=7")
    );
    assert_eq!(of("SELECT COUNT(*) FROM information_schema.PROCESSLIST"), format!("SELECT COUNT(*) FROM {list} known"));
    assert_eq!(instead_of("SELECT 1 FROM performance_schema.threads"), None);
}

/// Who may be refused. 8.0 and 8.4 show question marks, and MariaDB has another list.
#[test]
fn only_a_server_that_can_refuse_its_lists_has_statements_for_that() {
    for (version, expected) in
        [("8.0.46", false), ("8.4.13", false), ("9.7.1", true), ("26.10.0", true), ("12.3.2-MariaDB", false)]
    {
        assert_eq!(may_be_refused(Flavor::of_version(version), version), expected, "{version}");
    }
}

/// The reader swaps the lists in every statement, so a new read needs nothing for that. It only has to write their names as
/// all others do.
#[test]
fn every_declared_statement_about_the_lists_has_a_form_without_them() {
    let server = Server { flavor: Flavor::Mysql, version: REFUSING };
    let mut asked = 0;
    for read in DECLARED {
        for sql in (read.statements)(server).unwrap() {
            let form = instead_of(&sql);
            assert_eq!(
                form.is_some(),
                names_a_list(&sql),
                "{} writes the name of a list in its own way: {sql}",
                read.id
            );
            if let Some(form) = form {
                asked += 1;
                assert!(!names_a_list(&without_its_own_lists(&form)), "{} still asks for a list: {form}", read.id);
            }
        }
    }
    assert!(asked > 10, "{asked}");
}

/// A paged read sends its statements itself, one after the other, and asks each source again that has another way.
#[test]
fn every_source_of_a_paged_read_about_the_lists_has_another_way() {
    use crate::reads::native::operational::{Kind::*, Unanswered, Way};
    let mut asked = 0;
    for kind in [Status, Clients, InnoDb, ReadViews, Waits, Files, Tables, Transactions] {
        let usual = kind.query(Flavor::Mysql, REFUSING, 10, Way::Usual);
        let other = kind.next_way(Flavor::Mysql, Way::Usual, Unanswered::Unshown);
        assert_eq!(other, instead_of(&usual).map(|_| Way::OtherLists), "{kind:?}");
        if let Some(way) = other {
            asked += 1;
            assert_eq!(kind.query(Flavor::Mysql, REFUSING, 10, way), instead_of(&usual).unwrap());
            assert_eq!(kind.next_way(Flavor::Mysql, way, Unanswered::Unshown), None, "nobody is left to ask");
        }
    }
    assert_eq!(asked, 2);
}

/// The source of each package, without its tests and comments.
fn lines_of(package: &str) -> Vec<(String, String)> {
    fn files(directory: &Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() { files(&path, found) } else { found.push(path) }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(package).join("src");
    let mut found = Vec::new();
    files(&root, &mut found);
    let mut lines = Vec::new();
    for path in found {
        let name = path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        if !name.ends_with(".rs") || name.contains("test") || name.ends_with("native_acceptance.rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines_of_code: Vec<_> = text.lines().collect();
        let its_tests =
            lines_of_code.windows(2).position(|two| two[0] == "#[cfg(test)]" && two[1].ends_with("mod tests {"));
        let code = lines_of_code.get(..its_tests.unwrap_or(lines_of_code.len())).unwrap();
        lines.extend(
            code.iter().filter(|line| !line.trim_start().starts_with("//")).map(|line| (name.clone(), (*line).into())),
        );
    }
    assert!(lines.len() > 50, "{package}");
    lines
}

/// Another spelling is as good for the server, and then nobody would ask it in the other way. Its schema `sys` only reads the
/// same lists.
#[test]
fn nobody_writes_the_name_of_a_list_in_another_way() {
    const LISTS: [&str; 5] = ["processlist", "innodb_trx", "sys.session", "sys.innodb_lock_waits", "sys.x$"];
    let may_say = |package: &str, file: &str, line: &str| {
        let is_the_name = |name: &str| line.contains(name);
        match (package, file) {
            ("knowledge", "innodb_transactions/lists.rs") => {
                is_the_name("TRANSACTIONS: &str = \"INNODB_TRX\"") || is_the_name("SOURCE: &str = ")
            }
            ("knowledge", "reads/server_lists.rs") => {
                is_the_name(SESSIONS) || is_the_name("performance_schema.processlist ")
            }
            ("knowledge", "reads/native/activity/client_waits.rs") if is_the_name(STATES_SQL) => true,
            ("knowledge", _) => is_the_name(SESSIONS),
            // It answers a test.
            ("provider", "scripted_server.rs") => true,
            // The only statement that doesn't go through a reader.
            ("provider", "cancellation.rs") => is_the_name(SESSIONS),
            _ => false,
        }
    };
    let mut named = 0;
    for package in ["knowledge", "provider", "host"] {
        for (file, line) in lines_of(package) {
            // The Performance Schema has columns whose names begin like the list.
            let said = line.to_ascii_lowercase().replace("processlist_", "");
            let times: usize = LISTS.iter().map(|list| said.matches(list).count()).sum();
            assert!(times < 2, "{package}/{file} names two lists in one line: {line}");
            if times > 0 {
                named += 1;
                assert!(may_say(package, &file, &line), "{package}/{file} names a list in its own way: {line}");
            }
        }
    }
    assert!(named > 10, "{named}");
}

/// With a server whose Performance Schema is off, the swapped statement asks the server's own list once more.
#[test]
fn the_other_lists_are_only_asked_while_the_performance_schema_is_on() {
    for list in [sessions(), transactions()] {
        assert_eq!(list.matches("WHERE NOT @@GLOBAL.performance_schema").count(), 1, "{list}");
    }
    assert_eq!(RowLockList::of(Flavor::Mysql, REFUSING), RowLockList::PerformanceSchema);
}
