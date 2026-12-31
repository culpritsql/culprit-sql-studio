//! What a login has, in the server's own words. The server refuses some reads to a login without the right. From others,
//! such as the list of triggers, it leaves out what the login may not see and says nothing. Only the login's own rights
//! tell an empty list from a hidden one.
//!
//! `SHOW GRANTS` answers every login about itself. It also names what the login has through its active roles, which the
//! tables of `information_schema` don't.
//!
//! A session keeps the rights on every database that it had when it connected, so one answer is enough for it.
use crate::{
    names::Names,
    reads::{
        ScanRow,
        capture::recipes::rights::{READ_ROUTINES, SEE_SESSIONS, SHOW_ROUTINE, SHOW_VIEW},
        session::{QueryRead, missing_reason, query},
    },
};
use culprit_model::{Result, error::Held};

pub const SHOW_GRANTS_SQL: &str = "SHOW GRANTS";

/// What the login may do in one database, and with single tables of the server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants {
    /// On every database, on this one by its name, and on it by a pattern.
    everywhere: Vec<String>,
    named: Option<Vec<String>>,
    matched: Vec<String>,
    /// What MySQL takes back in this database from a right on every one.
    taken_back: Vec<String>,
    /// Rights on single tables, with the table: `SELECT ON mysql.proc`.
    on_tables: Vec<String>,
    /// The server answered, and every line of it could be read.
    complete: bool,
}

/// A line that says something about databases or their tables.
struct Line {
    rights: Vec<String>,
    /// `None` for every database.
    database: Option<String>,
    /// `None` for all tables of it.
    table: Option<String>,
    taken_back: bool,
}

impl Grants {
    /// What this login has in the database of `names`. If only this answer is missing, nothing is known.
    pub(crate) async fn read(reader: &mut impl QueryRead, names: Names<'_>) -> Result<Self> {
        match query(reader, SHOW_GRANTS_SQL).await {
            Ok(rows) => Ok(Self::of_rows(&rows, names)),
            Err(error) => missing_reason(error).map(|_| Self::default()),
        }
    }

    fn of_rows(rows: &[impl ScanRow], names: Names<'_>) -> Self {
        // A server that ignores the case of names keeps these in lower case, also in a pattern.
        let database = names.listed().ok();
        let lines: Vec<_> = rows.iter().filter_map(ScanRow::first_text).collect();
        let mut grants = Self { complete: !lines.is_empty() && lines.len() == rows.len(), ..Self::default() };
        for line in &lines {
            match objects(line) {
                Ok(Some(line)) => grants.add(line, database),
                Ok(None) => {}
                Err(Unreadable) => grants.complete = false,
            }
        }
        grants
    }

    /// `None` if nobody knows the name of the database in this list.
    fn add(&mut self, line: Line, database: Option<&str>) {
        let Some(pattern) = line.database else { return self.everywhere.extend(line.rights) };
        if let Some(table) = line.table {
            // One that lies in this database shows only itself, and no right of this list.
            self.on_tables.extend(line.rights.iter().map(|right| format!("{right} ON {pattern}.{table}")));
            return;
        }
        let Some(database) = database else {
            // The line may be about it.
            self.complete = false;
            if line.taken_back {
                self.taken_back.extend(line.rights);
            }
            return;
        };
        if line.taken_back {
            if pattern == database {
                self.taken_back.extend(line.rights);
            }
        } else if pattern == database || literal(&pattern).is_some_and(|name| name == database) {
            self.named.get_or_insert_default().extend(line.rights);
        } else if matches(&pattern, database) {
            self.matched.extend(line.rights);
        }
    }

    /// Whether the login has this right in the whole database.
    pub fn held(&self, right: &str) -> Held {
        let has = |rights: &[String], enough: &[&str]| {
            rights.iter().any(|one| one == "ALL PRIVILEGES" || enough.contains(&one.as_str()))
        };
        let enough = enough_for(right);
        if ONLY_EVERYWHERE.contains(&right) {
            return match has(&self.everywhere, &enough) {
                true => Held::Yes,
                false if self.complete => Held::No,
                false => Held::NotKnown,
            };
        }
        let everywhere = has(&self.everywhere, &enough_everywhere(right)) && !has(&self.taken_back, &enough);
        if everywhere
            || self.named.as_deref().is_some_and(|rights| has(rights, &enough))
            || has(&self.on_tables, &enough)
        {
            Held::Yes
        } else if has(&self.matched, &enough) {
            // The server takes only one of the lines for a database, and the one with its name goes first.
            if self.named.is_none() { Held::Yes } else { Held::NotKnown }
        } else if self.complete {
            Held::No
        } else {
            Held::NotKnown
        }
    }
}

/// What the server gives only for all databases at once. Every right on one database leaves it out.
const ONLY_EVERYWHERE: &[&str] = &[SEE_SESSIONS];

/// The rights of which each one shows all that `right` shows, in this database or on all of them.
fn enough_for(right: &str) -> Vec<&str> {
    match right {
        SHOW_ROUTINE | READ_ROUTINES => {
            vec![SHOW_ROUTINE, READ_ROUTINES, "SHOW CREATE ROUTINE", "EXECUTE", "ALTER ROUTINE"]
        }
        // Any right on the table does it, except to read it.
        SHOW_VIEW => vec![
            SHOW_VIEW,
            "TRIGGER",
            "REFERENCES",
            "INSERT",
            "UPDATE",
            "DELETE",
            "CREATE",
            "DROP",
            "INDEX",
            "ALTER",
            "CREATE VIEW",
        ],
        right => vec![right],
    }
}

/// On every database at once, a right can show more than on one.
fn enough_everywhere(right: &str) -> Vec<&str> {
    let mut enough = enough_for(right);
    if matches!(right, SHOW_ROUTINE | READ_ROUTINES) {
        enough.push("SELECT");
    }
    enough
}

struct Unreadable;

/// `Ok(None)` for a line about a role or anything else that isn't an object of a database.
fn objects(line: &str) -> std::result::Result<Option<Line>, Unreadable> {
    let (rest, taken_back) = match (line.strip_prefix("GRANT "), line.strip_prefix("REVOKE ")) {
        (Some(rest), _) => (rest, false),
        (_, Some(rest)) => (rest, true),
        _ => return Err(Unreadable),
    };
    let Some((rights, object)) = split_unquoted(rest, " ON ") else {
        // GRANT `role`@`%` TO ...
        return split_unquoted(rest, " TO ").map(|_| None).ok_or(Unreadable);
    };
    let (object, _) = split_unquoted(object, if taken_back { " FROM " } else { " TO " }).ok_or(Unreadable)?;
    let Some((database, table)) = split_unquoted(object, ".") else { return Ok(None) };
    let name = |name| if name == "*" { Ok(None) } else { unquoted(name).map(Some).ok_or(Unreadable) };
    let rights = rights.split(", ").map(|right| right.trim().to_ascii_uppercase()).collect();
    Ok(Some(Line { rights, database: name(database)?, table: name(table)?, taken_back }))
}

/// Split at the first `mark` that isn't part of a quoted name.
fn split_unquoted<'a>(text: &'a str, mark: &str) -> Option<(&'a str, &'a str)> {
    let mut quote = None;
    for (at, letter) in text.char_indices() {
        match quote {
            Some(open) if letter == open => quote = None,
            Some(_) => {}
            None if text[at..].starts_with(mark) => return Some((&text[..at], &text[at + mark.len()..])),
            None if matches!(letter, '`' | '"' | '\'') => quote = Some(letter),
            None => {}
        }
    }
    None
}

/// The server writes a name in backticks, or in double quotes if the session's SQL mode asks for them.
fn unquoted(name: &str) -> Option<String> {
    let quote = name.chars().next().filter(|first| matches!(first, '`' | '"'))?;
    let inner = name.strip_prefix(quote)?.strip_suffix(quote)?;
    Some(inner.replace(&format!("{quote}{quote}"), &quote.to_string()))
}

/// One step of a pattern for the names of databases: `%` is any text and `_` any letter, unless a backslash stands before.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Letter(char),
    AnyLetter,
    AnyText,
}

fn steps(pattern: &str) -> Vec<Step> {
    let mut letters = pattern.chars();
    let mut steps = Vec::new();
    while let Some(letter) = letters.next() {
        steps.push(match letter {
            '\\' => Step::Letter(letters.next().unwrap_or('\\')),
            '%' => Step::AnyText,
            '_' => Step::AnyLetter,
            letter => Step::Letter(letter),
        });
    }
    steps
}

/// The name, if the pattern stands for one name only.
fn literal(pattern: &str) -> Option<String> {
    let letter = |step| match step {
        Step::Letter(letter) => Some(letter),
        Step::AnyLetter | Step::AnyText => None,
    };
    steps(pattern).into_iter().map(letter).collect()
}

fn matches(pattern: &str, name: &str) -> bool {
    // Which beginnings of the pattern fit the letters so far.
    let steps = steps(pattern);
    let mut fits = vec![false; steps.len() + 1];
    fits[0] = true;
    let skip_any_text = |fits: &mut Vec<bool>| {
        for (at, step) in steps.iter().enumerate() {
            if *step == Step::AnyText && fits[at] {
                fits[at + 1] = true;
            }
        }
    };
    skip_any_text(&mut fits);
    for letter in name.chars() {
        let mut next = vec![false; steps.len() + 1];
        for (at, step) in steps.iter().enumerate().filter(|(at, _)| fits[*at]) {
            match step {
                Step::AnyText => next[at] = true,
                Step::AnyLetter => next[at + 1] = true,
                Step::Letter(own) => next[at + 1] |= *own == letter,
            }
        }
        skip_any_text(&mut next);
        fits = next;
    }
    fits[steps.len()]
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
