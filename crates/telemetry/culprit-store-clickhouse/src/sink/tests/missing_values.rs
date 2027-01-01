//! ClickHouse makes everything `Nullable` that it computes from a column that can be missing, and the reader refuses an
//! answer with another type than it expects. Only a server says the types, so this follows each value of an answer back
//! through the names of its statement to the columns of the tables.
use crate::client::QueryRequest;
use culprit_evidence::analytical::write_store::TableColumns;
use std::collections::BTreeSet;

/// What these return is never missing. `OVER` isn't a function, and the order of a window changes no type.
const NEVER_MISSING: &[&str] =
    &["OVER", "count", "countIf", "groupArray", "groupArrayIf", "ifNull", "isNotNull", "isNull", "uniqExact"];

/// Each value that this request expects as never missing although a column behind it can be.
pub(super) fn wrongly_expected(request: &QueryRequest, tables: &TableColumns) -> Vec<String> {
    let text = without_literals(&request.text);
    // A column of one table can be missing while the one with its name in another table never is.
    let read = tables.iter().filter(|(table, _)| text.contains(table.as_str())).flat_map(|(_, columns)| columns);
    let can_be_missing =
        read.filter(|(_, kind)| kind.starts_with("Nullable(")).map(|(name, _)| name.clone()).collect::<BTreeSet<_>>();
    let named = named(&text);
    let expected = request.columns.iter().filter(|column| !column.kind.starts_with("Nullable("));
    let wrong = expected.filter_map(|column| {
        let behind = behind(&column.name, &named, &can_be_missing, &mut BTreeSet::new())?;
        Some(format!("{} is expected as {}, and {behind} can be missing", column.name, column.kind))
    });
    wrong.collect()
}

fn behind(
    name: &str,
    named: &[(&str, &str)],
    can_be_missing: &BTreeSet<String>,
    seen: &mut BTreeSet<String>,
) -> Option<String> {
    let is_new = seen.insert(name.into());
    let mut values = named.iter().filter(|(other, _)| is_new && *other == name).map(|(_, value)| *value).peekable();
    if values.peek().is_none() {
        return can_be_missing.contains(name).then(|| name.into());
    }
    values.flat_map(passed_on).find_map(|used| behind(used, named, can_be_missing, seen))
}

fn without_literals(text: &str) -> String {
    text.split('\'').step_by(2).collect::<Vec<_>>().join("''")
}

/// Each name that the statement gives to a value, with that value.
fn named(text: &str) -> Vec<(&str, &str)> {
    let named =
        text.match_indices(" AS ").map(|(at, given)| (name(&text[at + given.len()..]), last_value(&text[..at])));
    named.filter(|(name, _)| !name.is_empty()).collect()
}

fn name(text: &str) -> &str {
    let end = text.find(|sign: char| !sign.is_alphanumeric() && sign != '_');
    &text[..end.unwrap_or(text.len())]
}

/// The last value of a list that isn't complete yet.
fn last_value(text: &str) -> &str {
    let mut depth = 0;
    for (at, sign) in text.char_indices().rev() {
        match sign {
            ')' | ']' => depth += 1,
            '(' | '[' | ',' if depth == 0 => return &text[at + 1..],
            '(' | '[' => depth -= 1,
            _ => {}
        }
        let begins = |word: &&&str| depth == 0 && text[at..].starts_with(**word);
        if let Some(word) = ["SELECT ", "DISTINCT "].iter().find(begins) {
            return &text[at + word.len()..];
        }
    }
    text
}

/// The names that can make this value a missing one.
fn passed_on(value: &str) -> Vec<&str> {
    let (mut used, mut rest) = (vec![], value);
    while let Some(sign) = rest.chars().next() {
        let word = name(rest);
        if ['[', '{'].contains(&sign) {
            // A list of missing values isn't missing itself, and neither is a parameter.
            rest = after_the_brackets(rest);
        } else if word.is_empty() {
            rest = &rest[sign.len_utf8()..];
        } else {
            rest = &rest[word.len()..];
            if NEVER_MISSING.contains(&word) {
                rest = after_the_brackets(rest);
            } else if !rest.starts_with(['.', '(']) {
                used.push(word);
            }
        }
    }
    used
}

fn after_the_brackets(text: &str) -> &str {
    let mut depth = 0;
    for (at, sign) in text.char_indices() {
        match sign {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => continue,
        }
        if depth == 0 {
            return &text[at + sign.len_utf8()..];
        }
    }
    ""
}
