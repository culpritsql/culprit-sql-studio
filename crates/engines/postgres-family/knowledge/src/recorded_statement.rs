//! What the ID of a statement in `pg_stat_statements` says about it. The server makes the ID from the parsed statement
//! without its constants, and counts the statement apart for each user.
use culprit_check_kit::recorded_statement::{CallLevel, StatementHash, StatementIdentity, TextKey};
use culprit_model::workload::family::{FamilyDifference, RecordedQuery};

/// `hash` says whether the server puts the tables or only their names into the ID.
pub fn identify<'q>(
    recorded: &RecordedQuery<'q>,
    hash: impl FnOnce(&'q str) -> StatementHash<'q>,
) -> Option<StatementIdentity<'q>> {
    let RecordedQuery { query, text, .. } = *recorded;
    let id = query.query_id.as_str();
    // Zero stands for a statement without an ID.
    id.parse::<i64>().ok().filter(|id| *id != 0)?;
    let qualifier = |name| query.qualifiers.get(name).map(String::as_str);
    Some(StatementIdentity {
        hash: hash(id),
        text_key: TextKey::NotKept,
        text,
        told_apart_by: qualifier("userid").map(|user| (FamilyDifference::User, user)).into_iter().collect(),
        object: None,
        level: match qualifier("toplevel") {
            Some("true") => CallLevel::TopLevel,
            Some("false") => CallLevel::Nested,
            _ => CallLevel::NotRecorded,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeQueryIdentity, workload::family::RecordedWork};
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
}
