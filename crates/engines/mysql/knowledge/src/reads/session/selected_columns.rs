//! Which columns a statement answers with, so that a test notices one that is read and never selected. A reader takes such
//! a column for one that the server left empty.
use std::{cell::RefCell, collections::BTreeSet};

thread_local! {
    static NEVER_SELECTED: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
}

/// The names of the columns, in lower case. `None` if the statement doesn't say them, like `SHOW` or `SELECT *`.
pub fn of(sql: &str) -> Option<BTreeSet<String>> {
    let signs = outside_brackets(sql);
    let start = signs.iter().position(|sign| sign.eq_ignore_ascii_case("SELECT"))? + 1;
    let ends = |sign: &&str| {
        ["FROM", "UNION", "WHERE", "ORDER", "LIMIT", ";"].iter().any(|end| sign.eq_ignore_ascii_case(end))
    };
    let list = &signs[start..];
    let list = &list[..list.iter().position(ends).unwrap_or(list.len())];
    if let (["*"], Some((_, inner))) = (list, sql.split_once("SELECT * FROM (")) {
        return of(inner);
    }
    let mut names = BTreeSet::new();
    for column in list.split(|sign| *sign == ",") {
        match column {
            ["*"] | [.., ".", "*"] => return None,
            [.., name] => names.insert(name.trim_matches('`').to_ascii_lowercase()),
            [] => return None,
        };
    }
    Some(names)
}

/// The words and signs of a statement, without comments, and with one sign for each pair of brackets or quotes.
fn outside_brackets(sql: &str) -> Vec<&str> {
    let is_word = |letter: char| letter.is_alphanumeric() || "_`@$".contains(letter);
    let (mut signs, mut open, mut at) = (Vec::new(), 0u32, 0);
    while let Some(letter) = sql[at..].chars().next() {
        let rest = &sql[at..];
        let after =
            |end: &str, from: usize| rest[from..].find(end).map_or(rest.len(), |found| from + found + end.len());
        let length = if rest.starts_with("/*") {
            after("*/", 2)
        } else if letter == '\'' {
            after("'", 1)
        } else if is_word(letter) {
            rest.find(|letter| !is_word(letter)).unwrap_or(rest.len())
        } else {
            letter.len_utf8()
        };
        open -= u32::from(letter == ')' && open > 0);
        if open == 0 && !letter.is_whitespace() && !rest.starts_with("/*") {
            signs.push(&rest[..length]);
        }
        open += u32::from(letter == '(');
        at += length;
    }
    signs
}

/// Somebody read this column of a row, and the statement that answered doesn't have it.
pub(super) fn note(column: &str) {
    NEVER_SELECTED.with_borrow_mut(|columns| columns.insert(column.to_owned()));
}

/// What was noted on this thread since the last call.
pub fn take_never_selected() -> BTreeSet<String> {
    NEVER_SELECTED.take()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::Rec;

    #[test]
    fn the_names_of_a_statement_are_those_that_the_server_answers_with() {
        let names = |sql| of(sql).map(|names| names.into_iter().collect::<Vec<_>>());
        let sql = "/* culprit SELECT x */ WITH me AS (SELECT a FROM b) SELECT /*+ MAX_EXECUTION_TIME(900) */ t.Id,
            CONCAT('a, b FROM ',c) AS `text`, (SELECT 1 FROM d LIMIT 1) AS waits, state FROM t WHERE hidden=1";
        assert_eq!(names(sql).unwrap(), ["id", "state", "text", "waits"]);
        assert_eq!(names("SELECT 1 AS one UNION ALL SELECT 2 AS two").unwrap(), ["one"]);
        let numbered = "/* culprit */ SELECT * FROM (SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS place FROM t
            WHERE state='on') listed ORDER BY place LIMIT 9";
        assert_eq!(names(numbered).unwrap(), ["id", "place"]);
        for unknown in ["SHOW GLOBAL STATUS", "SELECT * FROM t", "SELECT t.*, 1 AS one FROM t"] {
            assert_eq!(names(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn a_column_that_is_read_and_never_selected_is_noted() {
        let row = || Rec::from_values(vec![("id", 7u64.into())]);
        take_never_selected();
        let row_of = |sql| row().selected_by(sql);
        assert_eq!(row_of("SELECT id, NULL AS state FROM t").text("state"), None);
        assert!(!row_of("SELECT id FROM t").has_column("state"), "it asks first");
        assert_eq!(row_of("SHOW STATUS").text("state"), None);
        assert_eq!(row().text("state"), None, "no statement gave this row");
        assert_eq!(take_never_selected(), BTreeSet::new());
        assert_eq!(row_of("SELECT id FROM t WHERE state=1").text("State"), None);
        assert!(row_of("SELECT id FROM t").unsigned("age").is_err());
        assert_eq!(Vec::from_iter(take_never_selected()), ["age", "state"]);
    }
}
