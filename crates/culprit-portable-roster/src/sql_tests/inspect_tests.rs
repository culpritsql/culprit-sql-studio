use crate as culprit_portable_roster;
use culprit_model::sql::{creates_index_for_grammar, creates_unfiltered_index_for_grammar};

#[test]
fn each_engine_finds_the_statement_that_creates_an_index() {
    let mut expected = [true, false, false, true, true].into_iter().cycle().take(30);
    for owner in culprit_portable_roster::builtin_roster().engines() {
        for sql in [
            "CREATE INDEX sample ON orders (id)",
            "SELECT 'CREATE INDEX'",
            "/* note */ SELECT 1",
            "CREATE UNIQUE INDEX sample ON orders (id)",
            "SELECT 1; CREATE INDEX sample ON orders (id)",
        ] {
            assert_eq!(creates_index_for_grammar(sql, owner.grammar()), expected.next().unwrap());
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn each_engine_tells_an_index_with_a_filter_from_one_without() {
    let mut expected = [
        [true, false, false, false, true, false], // SQL Server
        [false, false, false, true, true, false], // PostgreSQL
        [false, false, false, true, true, false], // YugabyteDB
        [false, false, false, true, true, false], // MySQL
        [true, false, false, true, true, false],  // SQLite
        [false, false, false, true, true, false], // ClickHouse
    ]
    .into_iter()
    .flatten();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        for sql in [
            "CREATE INDEX sample ON orders ([where])",
            "CREATE INDEX sample ON orders (id) WHERE id > 0",
            "CREATE INDEX sample ON orders (id); SELECT 1",
            "CREATE INDEX sample ON orders (id) CREATE TABLE sample (id int)",
            "/* WHERE id = 1 */ CREATE INDEX sample ON orders (id)",
            "CREATE INDEX sample ON orders (id) /* unclosed",
        ] {
            assert_eq!(creates_unfiltered_index_for_grammar(sql, owner.grammar()), expected.next().unwrap());
        }
    }
    assert!(expected.next().is_none());
}
