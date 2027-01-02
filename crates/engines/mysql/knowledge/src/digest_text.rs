//! The text that the server keeps for a digest. For a statement that a client prepared, MySQL 9.7 keeps three: the statement
//! after `PREPARE`, after `EXECUTE` and after `DEALLOCATE`, each with a digest of its own. An `EXECUTE` that somebody typed
//! gets the same text there. MySQL 8.4 and MariaDB keep nothing for a statement that a client prepared, and the name of the
//! prepared statement for a typed one.
//!
//! | The client sent | MySQL 8.4 | MySQL 9.7 |
//! |---|---|---|
//! | `SELECT … WHERE id = 1` | ``SELECT … WHERE `id` = ?`` | ``SELECT … WHERE `id` = ?`` |
//! | the same, prepared | nothing | ``EXECUTE SELECT … WHERE `id` = ?`` |
//! | `EXECUTE s USING @a` | ``EXECUTE `s` USING @?`` | ``EXECUTE SELECT … WHERE `id` = ?`` |
//!
//! Only the text of the digest has the word. The sample of a statement, the statements of a session, their history and the list
//! of processes have the statement alone.

use crate::reads::Flavor;

/// How a statement begins. The server reserves each of these words, so none can be the name of a prepared statement, unless
/// it's in quotes. The digest has a quoted name in quotes too.
const BEGINNINGS: [&str; 15] = [
    "SELECT ", "WITH ", "( ", "TABLE ", "VALUES ", "INSERT ", "UPDATE ", "DELETE ", "REPLACE ", "SET ", "CALL ",
    "CREATE ", "ALTER ", "DROP ", "SHOW ",
];
const RUN: &str = "EXECUTE ";

/// Whether the server has a digest for what a client prepared.
pub(crate) fn has_what_clients_prepared(flavor: Flavor, version: &str) -> bool {
    flavor == Flavor::Mysql && flavor.version_at_least(version, [9, 7, 0])
}

fn statement_after<'t>(word: &str, text: &'t str) -> Option<&'t str> {
    text.strip_prefix(word).filter(|rest| BEGINNINGS.iter().any(|beginning| rest.starts_with(beginning)))
}

/// The statement that ran. What only prepares or forgets one keeps its word, because it ran nothing.
pub(crate) fn that_ran(text: &str) -> &str {
    statement_after(RUN, text).unwrap_or(text)
}

/// The word that says that a statement was only prepared or forgotten, and the statement. Whatever ran has no word.
pub(crate) fn word_and_statement(text: &str) -> (&'static str, &str) {
    let only = ["PREPARE ", "DEALLOCATE "].into_iter().find_map(|word| Some((word, statement_after(word, text)?)));
    only.unwrap_or_else(|| ("", that_ran(text)))
}

/// Whether a text of the digests is a procedure's call, or runs a statement that it doesn't name. In SQL.
pub(crate) fn runs_something_unseen() -> String {
    let seen: String = BEGINNINGS
        .iter()
        .filter(|beginning| **beginning != "CALL ")
        .map(|beginning| format!(" AND DIGEST_TEXT NOT LIKE '{RUN}{beginning}%'"))
        .collect();
    format!("(DIGEST_TEXT LIKE 'CALL %' OR DIGEST_TEXT LIKE '{RUN}%'{seen})")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As MySQL 9.7 and 8.4 wrote them.
    #[test]
    fn the_statement_of_a_digest_is_what_a_client_prepared() {
        for statement in [
            "SELECT NAME FROM `orders` WHERE `id` = ?",
            "UPDATE `orders` SET NAME = ? WHERE `id` = ?",
            "INSERT INTO `orders` VALUES (...)",
            "SET GLOBAL `net_read_timeout` = ?",
            "WITH `o` AS ( SELECT * FROM `orders` ) SELECT * FROM `o` WHERE `id` = ?",
            "CALL `p` ( )",
            "( SELECT ? ) UNION ( SELECT ? )",
        ] {
            let [run, prepared, forgotten] =
                ["EXECUTE", "PREPARE", "DEALLOCATE"].map(|word| format!("{word} {statement}"));
            assert_eq!(that_ran(&run), statement);
            assert_eq!([that_ran(&prepared), that_ran(&forgotten)], [&prepared, &forgotten], "they ran nothing");
            assert_eq!(word_and_statement(&prepared), ("PREPARE ", statement));
            assert_eq!(word_and_statement(&forgotten), ("DEALLOCATE ", statement));
            assert_eq!([word_and_statement(&run), word_and_statement(statement)], [("", statement); 2]);
            assert_eq!(that_ran(statement), statement);
        }
    }

    /// A procedure runs statements that the server keeps nowhere, also if a client prepared its call.
    #[test]
    fn only_a_call_and_a_typed_name_run_what_nobody_can_see() {
        let sql = runs_something_unseen();
        for (statement, seen) in [("SELECT", true), ("SET", true), ("CREATE", true), ("CALL", false)] {
            assert_eq!(sql.contains(&format!("NOT LIKE 'EXECUTE {statement} %'")), seen, "{statement}: {sql}");
        }
    }

    #[test]
    fn a_typed_name_of_a_prepared_statement_stays_what_it_is() {
        for typed in [
            "EXECUTE `s` USING @?",
            "EXECUTE `t`",
            // Words that the server doesn't reserve can be names, and the digest has them without quotes.
            "EXECUTE NAME USING @?",
            "EXECUTE `select`",
            "EXECUTE IMMEDIATE ?",
            "PREPARE `s` FROM ?",
            "DEALLOCATE PREPARE `s`",
            "EXECUTE",
        ] {
            assert_eq!((that_ran(typed), word_and_statement(typed)), (typed, ("", typed)));
        }
    }
}
