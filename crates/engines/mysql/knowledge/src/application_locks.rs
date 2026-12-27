//! The locks that an application makes up with `GET_LOCK()`. Where the server's list doesn't show who has one, the server
//! still says who has the lock with a certain name, and the statement that waits has that name.
//!
//! The name can contain a customer's number. It goes to the server as a parameter, and no answer shows it.

use crate::{invalid, lock_capture::SESSIONS};
use culprit_model::{GrammarProfile, Result, sql::lexer};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;

/// "MySQL 5.7 and later enforces a maximum length on lock names of 64 characters." MariaDB has the same limit. The server
/// refuses a question about a longer name.
/// <https://dev.mysql.com/doc/refman/8.4/en/locking-functions.html>
const MAX_NAME: usize = 64;
/// So many locks can be in one question.
pub const MAX_QUESTIONS: usize = MAX_BLOCKING_PARTICIPANTS as usize;

/// The words of the server's own list. These locks have only this one mode.
pub const RESOURCE: &str = "USER LEVEL LOCK";
pub const MODE: &str = "EXCLUSIVE";

/// Which sessions wait for such a lock, and in which statement.
pub const WAITING_SQL: &str =
    "SELECT ID AS id,STATE AS state,INFO AS info FROM information_schema.PROCESSLIST WHERE STATE='User lock'";

/// The one lock that a statement asks for by its name.
#[derive(Clone, PartialEq, Eq)]
pub struct AwaitedLock {
    name: String,
    /// Whether the statement can't wait for another one. A function, a trigger or a view that it uses can.
    pub is_only_one: bool,
}

impl AwaitedLock {
    /// `None` if the statement doesn't have the name as a plain text, or if it asks for more than one lock.
    pub fn of(sql: &str, grammar: &GrammarProfile) -> Option<Self> {
        let parts = parts(sql, grammar)?;
        let is = |part: &str, word: &str| part.eq_ignore_ascii_case(word);
        let mut calls = parts.windows(2).enumerate().filter(|(_, call)| is(call[0], "get_lock") && call[1] == "(");
        let (at, _) = calls.next()?;
        // A name with a dot in front is a function of the application.
        if calls.next().is_some() || at.checked_sub(1).is_some_and(|before| parts[before] == ".") {
            return None;
        }
        let name = parts.get(at + 2).filter(|_| parts.get(at + 3) == Some(&",")).copied().and_then(plain_text)?;
        let is_only_one = ["select", "do", "set"].iter().any(|word| is(parts[0], word))
            && parts.iter().filter(|part| **part == "(").count() == 1
            && !parts.iter().any(|part| is(part, "from"))
            && parts.iter().position(|part| *part == ";").is_none_or(|end| end + 1 == parts.len());
        Some(Self { name, is_only_one })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Every word, text and sign of a statement without its comments. `None` if the server's settings decide where a text ends.
fn parts<'a>(sql: &'a str, grammar: &GrammarProfile) -> Option<Vec<&'a str>> {
    let mut readings = grammar.modes.iter().map(|mode| {
        let mut parts = Vec::new();
        let mut keep = |range: std::ops::Range<usize>| parts.push(&sql[range]);
        lexer::lex_with_spans(sql, grammar, *mode, &mut Vec::new(), &mut |_| {}, &mut |_| {}, &mut keep).ok()?;
        Some(parts)
    });
    let first = readings.next()??;
    readings.all(|reading| reading.as_ref() == Some(&first)).then_some(first)
}

/// What a text in quotes says. Whether a backslash is one depends on the server's settings.
fn plain_text(quoted: &str) -> Option<String> {
    let quote = quoted.chars().next().filter(|quote| matches!(quote, '\'' | '"'))?;
    let inside = quoted.strip_prefix(quote)?.strip_suffix(quote)?;
    let name = inside.replace(&format!("{quote}{quote}"), &quote.to_string());
    let is_known = !inside.contains('\\') && !name.is_empty() && name.chars().count() <= MAX_NAME;
    is_known.then_some(name)
}

/// The question about one lock.
pub(crate) const QUESTION: &str = "SELECT CAST(? AS UNSIGNED) AS asked,IS_USED_LOCK(?) AS holder";

/// Who has each of these locks. Bind a number that tells whose question it is, and the lock's name, for each of them.
pub fn holders_query(locks: usize) -> Result<String> {
    if locks == 0 || locks > MAX_QUESTIONS {
        return Err(invalid());
    }
    let each = vec![QUESTION; locks].join(" UNION ALL ");
    Ok(format!("SELECT asked,holder FROM ({each} LIMIT {MAX_QUESTIONS}) h WHERE holder IS NOT NULL"))
}

/// The same for some threads, in the columns of the server's own list. Only a thread that still waits for such a lock is
/// in the answer. Bind the thread and the lock's name for each of them.
pub fn in_front_query(threads: usize) -> Result<String> {
    let holders = holders_query(threads)?;
    Ok(format!(
        "SELECT wt.PROCESSLIST_ID AS session,bt.PROCESSLIST_ID AS blocking,'{MODE}' AS mode,'{RESOURCE}' AS resource,NULL AS object,NULL AS index_name,NULL AS native_lock_id,NULL AS native_engine,wt.THREAD_ID AS requesting_native_thread,bt.THREAD_ID AS blocking_native_thread,'{MODE}' AS blocker_mode,'GRANTED' AS blocker_status,bt.PROCESSLIST_STATE AS blocker_state
 FROM ({holders} LIMIT {MAX_QUESTIONS}) o
 JOIN {SESSIONS} wt ON wt.THREAD_ID=o.asked AND wt.PROCESSLIST_STATE='User lock'
 JOIN {SESSIONS} bt ON bt.PROCESSLIST_ID=o.holder AND bt.THREAD_ID<>wt.THREAD_ID
 LIMIT {threads}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn awaited(sql: &str) -> Option<(String, bool)> {
        let lock = AwaitedLock::of(sql, culprit_mysql_portable::PROFILE.grammar())?;
        Some((lock.name, lock.is_only_one))
    }

    #[test]
    fn a_statement_that_does_nothing_else_waits_for_the_lock_that_it_names() {
        for sql in [
            "SELECT GET_LOCK('order 4711', 30)",
            "select get_lock ( 'order 4711' , 0.5 ) as got;",
            "DO GET_LOCK(\"order 4711\", -1)",
            "SET @got = GET_LOCK('order 4711', 10)",
            "/* the shop's importer */ SELECT GET_LOCK('order 4711', @patience)",
        ] {
            assert_eq!(awaited(sql), Some(("order 4711".into(), true)), "{sql}");
        }
        assert_eq!(awaited("SELECT GET_LOCK('the shop''s', 1)"), Some(("the shop's".into(), true)));
    }

    /// Something that it calls can ask for a lock as well.
    #[test]
    fn a_statement_that_does_more_is_likely_to_wait_for_the_lock_that_it_names() {
        for sql in [
            "SELECT GET_LOCK('order 4711', 30) FROM items",
            "SELECT GET_LOCK('order 4711', patience())",
            "SELECT GET_LOCK('order 4711', 30); UPDATE items SET price=1",
            "UPDATE items SET price=1 WHERE GET_LOCK('order 4711', 30)=1",
        ] {
            assert_eq!(awaited(sql), Some(("order 4711".into(), false)), "{sql}");
        }
    }

    #[test]
    fn a_name_that_the_statement_does_not_say_plainly_stays_unknown() {
        let long = format!("SELECT GET_LOCK('{}', 1)", "x".repeat(65));
        for sql in [
            "SELECT GET_LOCK(?, 30)",
            "SELECT GET_LOCK(@name, 30)",
            "SELECT GET_LOCK(CONCAT('order ', 4711), 30)",
            "SELECT GET_LOCK('order ' '4711', 30)",
            "SELECT GET_LOCK(_utf8mb4'order 4711', 30)",
            "SELECT GET_LOCK('order\\_4711', 30)",
            "SELECT GET_LOCK('order 4711', 30), GET_LOCK('order 4712', 30)",
            "SELECT shop.GET_LOCK('order 4711', 30)",
            "SELECT 'GET_LOCK(''order 4711'', 30)'",
            "SELECT GET_LOCK('', 30)",
            "SELECT GET_LOCK('order 47",
            "CALL import_order(4711)",
            &long,
        ] {
            assert_eq!(awaited(sql), None, "{sql}");
        }
    }

    #[test]
    fn a_question_has_as_many_places_as_locks_and_never_a_name() {
        for locks in [1, 3, MAX_QUESTIONS] {
            for sql in [holders_query(locks).unwrap(), in_front_query(locks).unwrap()] {
                assert_eq!(sql.matches('?').count(), 2 * locks);
            }
        }
        assert!(holders_query(0).is_err() && in_front_query(MAX_QUESTIONS + 1).is_err());
    }
}
