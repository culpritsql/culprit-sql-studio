//! A list that a statement returns as one text.
//!
//! A sort or a hash join needs workspace memory. On a server that has none left, such a statement waits behind the very
//! queries that it has to show. So a poll only goes through each view once, and Culprit joins what it finds. A scan also
//! costs less than a look-up per session: with 1,000 sessions, 3.3 ms instead of 18.6 ms for their connections.
use crate::row::{NativeRow, Val};

const BETWEEN_VALUES: char = ',';
const AFTER_AN_ENTRY: char = ';';

/// The text of a list with these values in each entry. `rest` is everything from `FROM` on. A list without entries is an
/// empty text, so `NULL` only means that nobody asked. The values are numbers, IDs, times and SQL Server's own names of
/// waits and states, which hold neither sign.
pub fn select(most: usize, values: &[&str], rest: &str) -> String {
    let values = values.join(&format!(",'{BETWEEN_VALUES}',"));
    format!("ISNULL((SELECT TOP ({most}) CONCAT({values},'{AFTER_AN_ENTRY}') {rest} FOR XML PATH('')),'')")
}

/// The text of a list. `None` if nobody asked for it.
pub fn text<'a>(answer: &'a NativeRow, name: &str) -> Option<&'a str> {
    match answer.get(name) {
        Some(Val::Text(text)) => Some(text),
        _ => None,
    }
}

/// The entries, or `None` if the text is damaged or cut off.
pub fn entries<const VALUES: usize>(text: &str) -> Option<Vec<[&str; VALUES]>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let entries = text.strip_suffix(AFTER_AN_ENTRY)?;
    entries.split(AFTER_AN_ENTRY).map(|entry| values(entry)).collect()
}

fn values<const VALUES: usize>(entry: &str) -> Option<[&str; VALUES]> {
    entry.split(BETWEEN_VALUES).collect::<Vec<_>>().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_read_as_a_whole_or_not_at_all() {
        assert_eq!(entries::<2>(""), Some(vec![]));
        assert_eq!(entries("51,7;"), Some(vec![["51", "7"]]));
        assert_eq!(entries("51,7;52,;"), Some(vec![["51", "7"], ["52", ""]]));
        for damaged in ["51,7", "51,7;52", "51;", "51,7,1;", "51,7;;", ";"] {
            assert_eq!(entries::<2>(damaged), None, "{damaged}");
        }
    }

    #[test]
    fn only_a_list_that_nobody_asked_for_has_no_text() {
        let row = NativeRow::of(&[("empty", Val::Text(String::new())), ("not_asked", Val::Null)]);
        assert_eq!((text(&row, "empty"), text(&row, "not_asked"), text(&row, "missing")), (Some(""), None, None));
        let sql = select(3, &["t.id", "t.name"], "FROM t");
        assert_eq!(sql, "ISNULL((SELECT TOP (3) CONCAT(t.id,',',t.name,';') FROM t FOR XML PATH('')),'')");
    }
}
