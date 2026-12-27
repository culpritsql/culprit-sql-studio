//! Whether the server shows this login every table of its database. ClickHouse lets every login ask for the tables, and
//! for their parts, merges and queues, and leaves out those that the login may not see. Only the login's own rights tell
//! an empty list from a hidden one.
use super::{Identity, Session};
use culprit_model::{
    Result,
    error::{DeclaredRight, Held},
};
use std::collections::BTreeMap;

pub(crate) const SHOW_TABLES: &str = "SHOW TABLES";
pub(crate) const SHOW_COLUMNS: &str = "SHOW COLUMNS";

/// A read's own right. Those to see tables and columns come first in it.
pub(super) const fn declared(right: &'static str) -> DeclaredRight {
    let declared = DeclaredRight::everywhere(right);
    if begins_with(right, SHOW_TABLES) {
        declared.shows_every_row_with(SHOW_TABLES)
    } else if begins_with(right, SHOW_COLUMNS) {
        declared.shows_every_row_with(SHOW_COLUMNS)
    } else {
        declared
    }
}

const fn begins_with(text: &str, start: &str) -> bool {
    let (text, start) = (text.as_bytes(), start.as_bytes());
    let mut at = 0;
    while at < start.len() {
        if at == text.len() || text[at] != start[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// The server answers for all tables of the session's database, with everything that roles, patterns and single tables
/// add or take away. These statements have no place for a `FORMAT`.
pub const CHECK_TABLES_SQL: &str = "/* culprit */ CHECK GRANT SHOW TABLES ON *";
pub const CHECK_COLUMNS_SQL: &str = "/* culprit */ CHECK GRANT SHOW COLUMNS ON *";
/// What the login has on its own. Of a role it says only the name.
pub const OWN_GRANTS_SQL: &str = "/* culprit */ SHOW GRANTS";

#[derive(serde::Deserialize)]
struct Checked {
    result: u8,
}

/// https://clickhouse.com/docs/changelogs/24.12
fn can_check(version: &str) -> bool {
    culprit_model::version_at_least(version, [24, 12, 0])
}

/// What to ask a server with this version about `right`.
pub fn statement(version: &str, right: &str) -> &'static str {
    match right {
        _ if !can_check(version) => OWN_GRANTS_SQL,
        SHOW_COLUMNS => CHECK_COLUMNS_SQL,
        _ => CHECK_TABLES_SQL,
    }
}

/// Whether the login has this right on every table of its database. If the server gives no answer, the report says that
/// nobody knows it.
pub(super) async fn held(session: &impl Session, owner: &Identity, right: &str) -> Held {
    match statement(&owner.version, right) {
        OWN_GRANTS_SQL => granted(session.rows(OWN_GRANTS_SQL, vec![]).await, &owner.database, right),
        check => checked(session.rows(check, vec![]).await),
    }
}

fn checked(answer: Result<Vec<Checked>>) -> Held {
    match answer.as_deref() {
        Ok([Checked { result: 1 }]) => Held::Yes,
        Ok([Checked { result: 0 }]) => Held::No,
        _ => Held::NotKnown,
    }
}

fn granted(answer: Result<Vec<BTreeMap<String, String>>>, database: &str, right: &str) -> Held {
    let has_it = answer.is_ok_and(|rows| {
        let lines: Vec<_> = rows.iter().flat_map(BTreeMap::values).map(String::as_str).collect();
        is_on_every_table(&lines, database, right)
    });
    if has_it { Held::Yes } else { Held::NotKnown }
}

/// Whether one line of these is enough. The server adds up what roles, patterns and single tables say, so without such a
/// line nobody knows it.
fn is_on_every_table(lines: &[&str], database: &str, right: &str) -> bool {
    let own = format!("{database}.*");
    let is_enough = |line: &&str| {
        let Some((rights, on)) = line.strip_prefix("GRANT ").and_then(|line| line.split_once(" ON ")) else {
            return false;
        };
        let on = on.split_once(" TO ").map_or(on, |(on, _)| on);
        // Who may read every column sees them and their tables.
        let shows = |one: &str| {
            ["ALL", "SHOW", "SELECT", SHOW_COLUMNS].contains(&one) || (one == SHOW_TABLES && right == SHOW_TABLES)
        };
        (on == "*.*" || on == own) && rights.split(", ").any(shows)
    };
    !lines.iter().any(|line| line.starts_with("REVOKE ")) && lines.iter().any(is_enough)
}

#[cfg(test)]
mod tests;
