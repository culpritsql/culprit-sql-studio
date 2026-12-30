//! What the ID of a statement in `pg_stat_statements` says about it. The server makes the ID from the parsed statement
//! without its constants, and counts the statement apart for each user.
use culprit_check_kit::recorded_statement::{
    CallLevel, FoundQueries, RecordedName, SeenRunning, StatementHash, StatementIdentity, TextKey,
};
use culprit_model::workload::family::{FamilyDifference, RecordedQuery};

/// `hash` says whether the server puts the tables or only their names into the ID.
pub fn identify<'q>(
    recorded: &RecordedQuery<'q>,
    hash: impl FnOnce(&'q str) -> StatementHash<'q>,
) -> Option<StatementIdentity<'q>> {
    let RecordedQuery { query, text, .. } = *recorded;
    let id = known_id(&query.query_id)?;
    let qualifier = |name| query.qualifiers.get(name).map(String::as_str);
    Some(StatementIdentity {
        hash: hash(id),
        text_key: TextKey::NotKept,
        text,
        told_apart_by: qualifier("userid").map(|user| (FamilyDifference::User, user)).into_iter().collect(),
        object: None,
        object_lookup: None,
        level: match qualifier("toplevel") {
            Some("true") => CallLevel::TopLevel,
            Some("false") => CallLevel::Nested,
            _ => CallLevel::NotRecorded,
        },
    })
}

/// Zero stands for a statement without an ID.
fn known_id(id: &str) -> Option<&str> {
    id.parse::<i64>().ok().filter(|id| *id != 0).map(|_| id)
}

/// Finds the statement that a session ran by the ID that `pg_stat_activity` showed. That view only shows the ID of the
/// statement that the client sent, never of one that a function runs. `recorded` are statements of the same database, and
/// `hash` says of each whether its ID also says which tables it uses.
pub fn find<'q>(
    seen: &SeenRunning<'_>,
    recorded: &[RecordedName<'q>],
    hash: impl Fn(&RecordedName<'q>) -> StatementHash<'q>,
) -> FoundQueries {
    let Some(id) = seen.query_hash.and_then(known_id) else { return FoundQueries::Unknown };
    let same: Vec<usize> = (0..recorded.len()).filter(|&place| recorded[place].query.query_id == id).collect();
    let is_nested =
        |place: &usize| recorded[*place].query.qualifiers.get("toplevel").is_some_and(|value| value == "false");
    let sent: Vec<usize> = same.iter().copied().filter(|place| !is_nested(place)).collect();
    let has_tables = sent.iter().all(|&place| matches!(hash(&recorded[place]), StatementHash::OfTables(_)));
    // Several reads can have brought the same row. Their last one counts.
    let is_one = sent.iter().all(|&place| recorded[place].query == recorded[sent[0]].query);
    match (sent.last(), has_tables) {
        // Each user has a row of their own, and the poll knows the user only by name.
        (Some(_), true) if !is_one => FoundQueries::Several(sent),
        (Some(place), true) => FoundQueries::Exact(*place),
        (Some(_), false) => FoundQueries::Family(sent),
        (None, _) if !same.is_empty() => FoundQueries::Family(same),
        // The server adds the row only when the statement is done, and it removes rows that are rarely used.
        (None, _) => FoundQueries::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeQueryIdentity, UtcInstant, workload::family::RecordedWork};
    use std::collections::BTreeMap;

    fn identified<T>(id: &str, qualifiers: &[(&str, &str)], read: impl Fn(Option<StatementIdentity<'_>>) -> T) -> T {
        let qualifiers = qualifiers.iter().map(|(name, value)| ((*name).into(), (*value).into())).collect();
        let query = NativeQueryIdentity { query_id: id.into(), qualifiers };
        let (context, text) = (BTreeMap::new(), Some("SELECT total FROM invoices WHERE id = $1"));
        let recorded =
            RecordedQuery { query: &query, context: &context, text, plans: vec![], work: RecordedWork::nothing() };
        read(identify(&recorded, StatementHash::OfTables))
    }

    #[test]
    fn a_statement_has_one_entry_for_each_user_and_level() {
        for (level, expected) in [("true", CallLevel::TopLevel), ("false", CallLevel::Nested)] {
            identified("-7472825025038918379", &[("userid", "10"), ("toplevel", level)], |identity| {
                let identity = identity.unwrap();
                assert_eq!(identity.hash, StatementHash::OfTables("-7472825025038918379"));
                assert_eq!(identity.told_apart_by, [(FamilyDifference::User, "10")].into());
                assert_eq!((identity.level, identity.text_key), (expected, TextKey::NotKept));
                assert_eq!(identity.text, Some("SELECT total FROM invoices WHERE id = $1"));
            });
        }
        identified("17", &[], |identity| {
            let identity = identity.unwrap();
            assert_eq!((identity.level, identity.told_apart_by.len()), (CallLevel::NotRecorded, 0));
        });
    }

    #[test]
    fn an_entry_without_an_id_is_no_known_statement() {
        for id in ["0", "", "not a number"] {
            assert!(identified(id, &[("userid", "10")], |identity| identity.is_none()), "{id}");
        }
    }

    #[test]
    fn a_running_statement_is_the_one_that_the_client_sent_with_its_id() {
        let row = |id: &str, user: &str, top: Option<&str>| {
            let top = top.map(|top| ("toplevel".to_owned(), top.to_owned()));
            let qualifiers = std::iter::once(("userid".to_owned(), user.to_owned())).chain(top).collect();
            NativeQueryIdentity { query_id: id.into(), qualifiers }
        };
        let (nothing, at) = (BTreeMap::new(), UtcInstant::parse("2030-05-06T10:00:00Z").unwrap());
        let find = |id: Option<&str>, rows: &[NativeQueryIdentity], has_tables: bool| {
            let seen = SeenRunning { at: &at, database: "shop", history_name: None, code: None, query_hash: id };
            let recorded: Vec<_> = rows.iter().map(|query| RecordedName { query, context: &nothing }).collect();
            find(&seen, &recorded, |one| match has_tables {
                true => StatementHash::OfTables(&one.query.query_id),
                false => StatementHash::OfText { hash: &one.query.query_id, schema: None },
            })
        };
        let (sent, nested) = (row("-42", "7", Some("true")), row("-42", "7", Some("false")));
        let (by_another, other) = (row("-42", "8", Some("true")), row("9", "7", Some("true")));
        let rows = [other.clone(), sent.clone(), nested.clone()];
        assert_eq!(find(Some("-42"), &rows, true), FoundQueries::Exact(1));
        assert_eq!(find(Some("-42"), &rows, false), FoundQueries::Family(vec![1]), "it can mean other tables");
        assert_eq!(find(Some("-42"), &[row("-42", "7", None)], true), FoundQueries::Exact(0), "an older extension");
        assert_eq!(find(Some("-42"), &[sent.clone(), sent.clone()], true), FoundQueries::Exact(1), "read twice");
        assert_eq!(find(Some("-42"), &[sent, by_another], true), FoundQueries::Several(vec![0, 1]));
        assert_eq!(find(Some("-42"), &[nested], true), FoundQueries::Family(vec![0]), "only a function ran it so far");
        assert_eq!(find(Some("-42"), &[other], true), FoundQueries::Unknown, "it isn't done yet");
        for unknown in [None, Some("0"), Some("")] {
            assert_eq!(find(unknown, &rows, true), FoundQueries::Unknown, "{unknown:?}");
        }
    }
}
