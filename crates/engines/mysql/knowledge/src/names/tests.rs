use super::{COLUMNS, Names, Spelling, stored, typed};
use crate::reads::{
    Flavor,
    session::{Rec, Value},
};
use std::path::Path;

/// Parts of SQL: a name with its alias, a text in quotes, or a sign.
fn parts(sql: &str) -> Vec<&str> {
    let is_word = |letter: char| letter.is_alphanumeric() || "_.@$".contains(letter);
    let mut parts = Vec::new();
    let mut rest = sql.trim_start();
    while let Some(first) = rest.chars().next() {
        let end = if is_word(first) {
            rest.find(|letter| !is_word(letter)).unwrap_or(rest.len())
        } else if first == '\'' {
            rest[1..].find('\'').map_or(rest.len(), |end| end + 2)
        } else {
            let sign = ["<=>", "<>", "!=", "<=", ">=", "||"].into_iter().find(|sign| rest.starts_with(sign));
            sign.map_or(first.len_utf8(), str::len)
        };
        parts.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    parts
}

/// Whether the column has the name of a database or of a table. An alias counts too, unless it says that its name is exact.
fn is_name(part: &str) -> bool {
    let (list, column) = part.rsplit_once('.').unwrap_or(("", part));
    let column = column.to_ascii_uppercase();
    if column.starts_with("EXACT_") || column == "PERFORMANCE_SCHEMA" || column.starts_with('@') {
        return false;
    }
    let is_alias = !list.is_empty() && matches!(column.as_str(), "NAME" | "TABLE") && list.len() < 3;
    is_alias && part.ends_with(char::is_lowercase)
        || ["_SCHEMA", "SCHEMA_NAME", "TABLE_NAME", "OBJECT_NAME", "_OBJECT_TABLE", "_DB", "DB_NAME", "DATABASE_NAME"]
            .iter()
            .any(|name| column.ends_with(name))
        || column == "DB"
}

/// The places where a statement compares a name like a word.
pub(crate) fn compared_like_words(sql: &str) -> Vec<String> {
    let parts = parts(sql);
    let is = |at: usize, word: &str| parts.get(at).is_some_and(|part| part.eq_ignore_ascii_case(word));
    let compares = |at: usize| ["=", "<>", "!=", "<=>", "<", ">", "<=", ">="].iter().any(|sign| is(at, sign));
    // `(` opens the list of an `IN`. A list of texts is about the server's own names.
    let is_exact = |at: usize| {
        let at = at + usize::from(is(at, "("));
        is(at, "DATABASE")
            || is(at, "CAST")
            || is(at, "SELECT") && is(at + 1, "CAST")
            || parts.get(at).is_some_and(|part| part.starts_with('\''))
    };
    let mut found = Vec::new();
    let mut tell = |at: usize| found.push(parts[at.saturating_sub(3)..(at + 4).min(parts.len())].join(" "));
    for (at, part) in parts.iter().enumerate() {
        if is_name(part) {
            let of_a_list = usize::from(is(at + 1, "NOT"));
            let of_a_kind = ["IN", "LIKE", "BETWEEN", "REGEXP"].iter().any(|word| is(at + 1 + of_a_list, word));
            let on_the_left = compares(at + 1) && !is_exact(at + 2) || of_a_kind && !is_exact(at + 2 + of_a_list);
            // On the right of a sign, the other side decides: `CAST(… AS BINARY)=OBJECT_NAME` is exact.
            let is_after_exact = at >= 3 && is(at - 2, ")") && is(at - 3, "BINARY");
            let is_after_text = at >= 2 && parts[at - 2].starts_with('\'');
            let on_the_right = at >= 1 && compares(at - 1) && !is_after_exact && !is_after_text;
            if on_the_left || on_the_right {
                tell(at);
            }
        }
        // Everything up to the end of the list, except what is inside a function.
        let distinct = is(at, "DISTINCT");
        if distinct || is(at, "BY") && (is(at.wrapping_sub(1), "GROUP") || is(at.wrapping_sub(1), "PARTITION")) {
            let mut depth = 0;
            for (column, part) in parts.iter().enumerate().skip(at + 1) {
                match *part {
                    "(" => depth += 1,
                    ")" => depth -= 1,
                    _ if depth > 0 => {}
                    word if ["FROM", "ORDER", "HAVING", "LIMIT", "UNION", "WINDOW", "SEPARATOR"]
                        .iter()
                        .any(|end| word.eq_ignore_ascii_case(end)) =>
                    {
                        break;
                    }
                    word if (is_name(word) || ["name", "table"].contains(&word)) && !is(column - 1, "AS") => {
                        tell(column)
                    }
                    _ => {}
                }
                if depth < 0 {
                    break;
                }
            }
        }
        // A list may only say that a name is exact if it is.
        if part.starts_with("exact_")
            && is(at.wrapping_sub(1), "AS")
            && !(is(at.wrapping_sub(2), ")") && is(at.wrapping_sub(3), "BINARY"))
        {
            tell(at);
        }
    }
    found
}

/// The texts in a file of Rust, without the comments and without the tests at its end.
fn texts(code: &str) -> Vec<String> {
    let mut texts = Vec::new();
    let mut rest = code.split("#[cfg(test)]\nmod ").next().unwrap();
    while let Some(at) = rest.find(['"', '/', '\'']) {
        let (before, from) = rest.split_at(at);
        rest = if from.starts_with("//") {
            from.split_once('\n').map_or("", |(_, next)| next)
        } else if let Some(quote) = ["'\"'", "'\\\"'"].into_iter().find(|quote| from.starts_with(quote)) {
            &from[quote.len()..]
        } else if let Some(text) = from.strip_prefix('"') {
            let marks = before.len() - before.trim_end_matches('#').len();
            let is_raw = before.trim_end_matches('#').ends_with('r');
            let end = match is_raw {
                true => text.find(&format!("\"{}", "#".repeat(marks))),
                false => {
                    let mut escaped = false;
                    text.find(|letter| {
                        let ends = letter == '"' && !escaped;
                        escaped = letter == '\\' && !escaped;
                        ends
                    })
                }
            };
            let end = end.expect("a text ends") + 1;
            texts.push(from[1..end].replace("\\\n", " ").replace("\\\"", "\""));
            &from[end + 1..]
        } else {
            &from[1..]
        };
    }
    texts
}

/// It reads the code itself, so a new statement can't be forgotten here.
#[test]
fn no_statement_compares_the_name_of_a_database_or_a_table_like_a_word() {
    let packages = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let (mut folders, mut read, mut like_words) = (vec![packages.to_owned()], 0, Vec::new());
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.contains("test") || name == "target" {
                continue;
            }
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                for text in texts(&std::fs::read_to_string(&path).unwrap()) {
                    read += 1;
                    let place = path.strip_prefix(packages).unwrap().display();
                    like_words.extend(compared_like_words(&text).into_iter().map(|found| format!("{place}: {found}")));
                }
            }
        }
    }
    assert!(read > 5_000, "only {read} texts were read");
    assert!(like_words.is_empty(), "{like_words:#?}");
}

#[test]
fn a_comparison_like_a_word_is_found_wherever_it_stands() {
    for sql in [
        "WHERE SCHEMA_NAME=? AND DIGEST IS NOT NULL",
        "WHERE db = ? AND start_time >= 1",
        "WHERE ID=? AND DB=? AND ID<>CONNECTION_ID()",
        "WHERE ?=t.PROCESSLIST_DB",
        "WHERE t.PROCESSLIST_DB<=>?",
        "WHERE TABLE_NAME IN (?,?)",
        "WHERE TABLE_NAME NOT IN (?)",
        "WHERE OBJECT_NAME LIKE ?",
        "JOIN information_schema.TABLES t ON t.TABLE_NAME = c.TABLE_NAME",
        "JOIN list b ON b.kind=p.kind AND b.name=p.name",
        "WHERE LOWER(TABLE_SCHEMA)=TABLE_SCHEMA",
        "SELECT DISTINCT OBJECT_SCHEMA FROM locks",
        "SELECT DISTINCT kind,db,name FROM locks",
        "SELECT MAX(id) FROM locks GROUP BY thread,OBJECT_NAME HAVING MAX(id)=0",
        "ROW_NUMBER() OVER (PARTITION BY TABLE_NAME ORDER BY id)",
        "SELECT OBJECT_NAME AS exact_name FROM locks",
        "SELECT LOWER(OBJECT_NAME) AS exact_name FROM locks",
    ] {
        assert_eq!(compared_like_words(sql).len().min(1), 1, "{sql}");
    }
    for sql in [
        "WHERE SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST IN (?,?)",
        "WHERE CAST(TABLE_NAME AS BINARY) IN (?,?)",
        "WHERE TABLE_SCHEMA='performance_schema' AND TABLE_NAME IN ('threads','hosts')",
        "WHERE CAST(? AS BINARY)=DB",
        "SELECT TABLE_NAME AS name,OBJECT_SCHEMA AS db FROM t ORDER BY TABLE_NAME LIMIT 3",
        "SELECT CAST(OBJECT_NAME AS BINARY) AS exact_name FROM t GROUP BY exact_name",
        "JOIN list b ON b.exact_db=p.exact_db AND b.exact_name=p.exact_name",
        "SELECT COUNT(DISTINCT CAST(TABLE_NAME AS BINARY)) FROM t WHERE TABLE_NAME IS NOT NULL",
        "LEFT JOIN setup_instruments i ON i.NAME=w.EVENT_NAME",
        "SELECT DISTINCT CAST(OBJECT_SCHEMA AS BINARY) AS its_schema FROM performance_schema.metadata_locks",
        "WHERE c.TABLE_SCHEMA = DATABASE()",
        "SELECT @@performance_schema=1",
    ] {
        assert_eq!(compared_like_words(sql), Vec::<String>::new(), "{sql}");
    }
}

#[test]
fn the_texts_of_a_file_are_found_whole() {
    let code = "/// It's \"no\" text.\nlet a = \"SELECT \\\"x\\\" \\\n  FROM t\"; let b = '\"'; let c = r#\"a \"b\" c\"#; let d = 'x'; // \"no\"\nlet e = \"last\";\n#[cfg(test)]\nmod tests { const T: &str = \"no\"; }";
    assert_eq!(texts(code), ["SELECT \"x\"    FROM t", "a \"b\" c", "last"]);
}

/// What the server says about the name of its database.
fn said(setting: Option<u64>, folded: &str) -> Rec {
    Rec::from_values(vec![("names_case", setting.into()), ("folded_name", folded.into())])
}

/// The names in the lists of the sessions, of the statements and of the routines. An error is its reason.
fn lists(flavor: Flavor, database: &str, spelling: &Spelling) -> [Result<String, String>; 3] {
    let names = Names { database, flavor, spelling };
    [names.listed(), names.of_statements(), names.of_programs()]
        .map(|name| name.map(str::to_owned).map_err(|error| error.message))
}

/// The rows are those of servers with the three settings. `LOWER()` gave the last name of each.
#[test]
fn a_statement_asks_each_list_for_the_name_that_this_list_has() {
    let ok = |name: &str| Ok::<_, String>(name.to_owned());
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        for (setting, database, folded) in
            [(0, "Shop", "shop"), (0, "ẞtore", "ẞtore"), (1, "shop", "shop"), (1, "lädchen", "lädchen")]
        {
            let spelling = Spelling::of(&said(Some(setting), folded), database, flavor);
            assert_eq!(lists(flavor, database, &spelling), [ok(database), ok(database), ok(database)], "{setting}");
        }
        for (database, folded) in [
            ("Shop", "shop"),
            ("shop", "shop"),
            // An accent makes another database, and stays.
            ("SHÓP", "shóp"),
            ("Склад", "склад"),
            ("İstanbul", "istanbul"),
            // Letter by letter: the last sigma isn't the one for the end of a word.
            ("ΟΔΟΣ", "οδοσ"),
        ] {
            let spelling = Spelling::of(&said(Some(2), folded), database, flavor);
            let [sessions, statements, routines] = lists(flavor, database, &spelling);
            assert_eq!(sessions, ok(folded), "{database}");
            match flavor {
                Flavor::Mysql => assert_eq!((statements, routines), (ok(folded), ok(database))),
                Flavor::Mariadb => {
                    let reason = statements.unwrap_err();
                    assert!(reason.contains("counts a statement once for each way in which clients write"), "{reason}");
                    assert!(reason.contains(database), "{reason}");
                    assert_eq!(routines, ok(folded));
                }
            }
        }
    }
}

/// The server left these letters as they are in one list and folded them in another. The first one is among the 16 that
/// MariaDB 10.11 also accepts in lower case.
#[test]
fn a_name_with_a_letter_that_the_server_cannot_fold_everywhere_is_said_to_be_unknown() {
    for letter in ["Ƞ", "ẞ", "Ꭰ", "Ა", "Ⰰ", "Ⲁ", "Ᲊ"] {
        let database = format!("{letter}tore");
        for setting in [1, 2] {
            let spelling = Spelling::of(&said(Some(setting), &database), &database, Flavor::Mariadb);
            assert_eq!(spelling, Spelling::RareLetter, "{database} {setting}");
            for reason in lists(Flavor::Mariadb, &database, &spelling) {
                assert!(reason.unwrap_err().contains("doesn't turn into lower case everywhere"), "{database}");
            }
        }
        let small = database.to_lowercase();
        let spelling = Spelling::of(&said(Some(1), &small), &small, Flavor::Mariadb);
        assert_eq!(spelling, Spelling::Stored, "{small} is the same in every list");
    }
    for silent in [said(None, "shop"), said(Some(3), "shop"), Rec::from_values(vec![])] {
        let spelling = Spelling::of(&silent, "shop", Flavor::Mysql);
        assert_eq!(spelling, Spelling::Unsaid);
        let [sessions, ..] = lists(Flavor::Mysql, "shop", &spelling);
        assert!(sessions.unwrap_err().contains("didn't say whether it ignores the case of names"));
    }
}

/// The servers' `UPPER()` gave the second name of each. With the first three, a client on MariaDB can also write `Ƞtore`,
/// `CAFÉ_Ȼ` or `Βtore`, and its session is then listed under a name that `LOWER()` doesn't turn into the one of the database.
#[test]
fn a_name_that_mariadb_also_opens_under_one_that_its_lists_keep_is_said_to_be_unknown() {
    for (database, raised, opens_twice) in [
        ("ƞtore", "ƞTORE", true),
        ("Café_ȼ", "CAFÉ_ȼ", true),
        ("ϐtore", "ΒTORE", true),
        // The server knows the capital of this one.
        ("ӂtore", "ӁTORE", false),
        ("ΒΙΒΛΙΟ", "ΒΙΒΛΙΟ", false),
        // The capitals of these have another folder, or there is none.
        ("მაღაზია", "მაღაზია", false),
        ("ꭰ", "ꭰ", false),
        ("straße_1", "STRAßE_1", false),
        ("店", "店", false),
    ] {
        let small = database.to_lowercase();
        let spelling = |flavor, setting: u64, raised: Option<&str>| {
            let raised = raised.map_or(Value::Null, Value::from);
            let folded = small.as_str().into();
            let said = vec![("names_case", setting.into()), ("folded_name", folded), ("raised_name", raised)];
            Spelling::of(&Rec::from_values(said), database, flavor)
        };
        let unless_twice = |known| if opens_twice { Spelling::RareLetter } else { known };
        let folded = || Spelling::Folded(small.clone());
        assert_eq!(spelling(Flavor::Mariadb, 2, Some(raised)), unless_twice(folded()), "{database}");
        assert_eq!(spelling(Flavor::Mariadb, 1, Some(raised)), unless_twice(Spelling::Stored), "{database}");
        // This disk tells the two folders apart.
        assert_eq!(spelling(Flavor::Mariadb, 1, None), Spelling::Stored, "{database}");
        // MySQL refuses the other name.
        assert_eq!(spelling(Flavor::Mysql, 2, Some(raised)), folded(), "{database}");
    }
}

/// These are the sessions of three clients on MariaDB with the setting 2, and of others beside them.
#[test]
fn a_row_of_the_database_gets_the_name_of_the_catalog_and_no_other_row_does() {
    let after = |spelling: &Spelling| {
        let listed = ["Shop", "shop", "SHOP", "shóp", "store"].map(Value::from).into_iter().chain([Value::Null]);
        let mut rows = listed.map(|db| Rec::from_values(vec![("db", db)])).collect::<Vec<_>>();
        let names = Names { database: "Shop", flavor: Flavor::Mariadb, spelling };
        names.as_in_the_catalog(&mut rows, &["db", "request_db"]).unwrap();
        rows.iter().map(|row| row.text("db").unwrap_or_default()).collect::<Vec<_>>()
    };
    assert_eq!(after(&Spelling::Folded("shop".into())), ["Shop", "Shop", "Shop", "shóp", "store", ""]);
    assert_eq!(after(&Spelling::Stored), ["Shop", "shop", "SHOP", "shóp", "store", ""]);
}

#[test]
fn the_counters_of_a_table_are_found_under_its_folded_name() {
    let tables = || ["Stock", "orders", "Stock", "Lines", "lines", "Lines"].map(str::to_owned).into_iter();
    let folded = Spelling::Folded("shop".into());
    let counted = Names { spelling: &folded, ..stored(Flavor::Mysql, "Shop") }.tables(tables());
    assert_eq!(
        ["stock", "orders", "gone", "lines"].map(|name| counted.in_the_catalog(name)),
        [Some("Stock".into()), Some("orders".into()), None, None],
        "nobody knows whose counters `lines` has"
    );
    // `stock` can be another table here.
    let exact = stored(Flavor::Mysql, "Shop").tables(tables());
    assert_eq!(["stock", "gone"].map(|name| exact.in_the_catalog(name)), [Some("stock".into()), Some("gone".into())]);
}

/// MariaDB lists who connected as `SHOP` under that name. Asked for `shop`, it would leave out that session without a word.
#[test]
fn a_list_with_names_as_clients_wrote_them_is_folded_on_mariadb() {
    use crate::{
        activity::{instrumented_query, progress_session_query, selected_request_query},
        reads::native::activity::client_waits,
        request_work, scan, workload,
    };
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        let version = if flavor == Flavor::Mysql { "8.4.0" } else { "11.8.0" };
        let of_threads = [
            instrumented_query(flavor, version, 501, true),
            instrumented_query(flavor, version, 501, false),
            selected_request_query(flavor, "NULL AS info", "", 2),
            request_work::statement_query(flavor),
            scan::signals::unencrypted_tcp_sessions_sql(flavor),
        ];
        let of_processes = [client_waits::query(flavor, true), progress_session_query(flavor)];
        let of_the_log = [workload::slow_log_query(flavor, true, 5)];
        for (column, statements) in
            [("t.PROCESSLIST_DB", &of_threads[..]), ("DB", &of_processes[..]), ("db", &of_the_log[..])]
        {
            for sql in statements {
                let sql = sql.replace(" = CAST(", "=CAST(");
                let compared = match flavor {
                    Flavor::Mysql => format!(" {column}=CAST(? AS BINARY)"),
                    Flavor::Mariadb => {
                        format!(" IF(@@lower_case_table_names=2,LOWER({column}),{column})=CAST(? AS BINARY)")
                    }
                };
                assert_eq!(sql.matches(&compared).count(), 1, "{compared}: {sql}");
                assert_eq!(compared.trim_start(), format!("{}=CAST(? AS BINARY)", typed(flavor, column)));
            }
        }
    }
}

#[test]
fn the_first_statement_of_a_connection_says_how_the_server_spells_names() {
    for sql in [crate::instance::connection_context_sql(), crate::probe::probe_sql()] {
        assert!(sql.starts_with(&format!("SELECT {COLUMNS},")), "{sql}");
        assert_eq!(sql.matches('?').count(), 1, "{sql}");
    }
}
