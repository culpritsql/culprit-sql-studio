//! SQL Server's declaration spelling and database-level parameterization advice, and what Query Store's hashes and
//! handles say about a statement.

use crate::query_store::{
    definitions::{BATCH_HANDLE, LOOKUP_RIGHT, OBJECT_LOOKUP, OBJECT_NAME, STATEMENT_HANDLE},
    matching,
};
use culprit_check_kit::{
    Wording,
    recorded_statement::{
        CallLevel, FoundQueries, RecordedName, RecordedPlan, RecordedStatements, SeenRunning, StatementHash,
        StatementIdentity, TextKey,
    },
    workload_family::{FamilyPolicy, SampleSplit},
};
use culprit_model::{
    NativePlanIdentity, NativeValue,
    workload::family::{FamilyDifference, RecordedQuery},
};
use culprit_protocol::activity::NameLookup;

pub const POLICY: FamilyPolicy =
    FamilyPolicy { sample_split: |text| Some(sample_split(text)), statement_body, parameterize_database };

/// Query Store gives a statement another ID for each object, batch, declaration of its parameters and set of
/// connection settings.
pub struct QueryStoreStatements;

impl RecordedStatements for QueryStoreStatements {
    fn identify<'q>(&self, recorded: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        let RecordedQuery { query, context, .. } = *recorded;
        let native = |name: &str| query.qualifiers.get(name).map(String::as_str);
        let known = |name: &str| context.get(name).map(NativeValue::to_compare);
        let handle = known(STATEMENT_HANDLE);
        let split = recorded.text.map(split_declaration);
        // The statement handle shows that this definition was read with its handles. A missing batch handle then means
        // that there is none, which is a difference to a query that has one.
        let batch = known(BATCH_HANDLE).or(handle.map(|_| ""));
        Some(StatementIdentity {
            // One text that meant the table of another schema got another hash, and kept its handle.
            hash: StatementHash::OfTables(native("query_hash")?),
            text_key: handle.map_or(TextKey::Missing, TextKey::Recorded),
            text: split.map(|(_, body)| body),
            told_apart_by: [
                (FamilyDifference::Batch, batch),
                (FamilyDifference::Object, native("object_id")),
                (FamilyDifference::Parameters, split.map(|(declaration, _)| declaration.unwrap_or_default())),
                (FamilyDifference::Settings, native("context_settings_id")),
            ]
            .into_iter()
            .filter_map(|(difference, value)| Some((difference, value?)))
            .collect(),
            object: known(OBJECT_NAME),
            object_lookup: known(OBJECT_LOOKUP)
                .zip(known(LOOKUP_RIGHT))
                .map(|(command, right)| NameLookup { command: command.into(), permission: right.into() }),
            // Query Store doesn't say which statement called this one.
            level: CallLevel::NotRecorded,
        })
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        None
    }

    fn find(&self, seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], complete: bool) -> FoundQueries {
        matching::find(seen, recorded, complete)
    }

    fn plan_of<'p>(&self, seen: &SeenRunning<'_>, plan: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        Some(matching::plan_of(seen, plan))
    }
}

pub fn sample_split(text: &str) -> SampleSplit {
    match split_declaration(text) {
        (Some(declaration), body) if !auto_parameterized(declaration) && !has_literals(body) => {
            SampleSplit::Declarations(vec![declaration.trim().to_owned()])
        }
        _ => SampleSplit::Unknown,
    }
}

pub fn parameterize_database(wording: &Wording<'_>) -> Option<culprit_model::SuggestedSql> {
    use culprit_model::{AdviceSql, SuggestedSql};
    use culprit_mssql_portable::advice_fragments as frag;

    (wording.server().engine == culprit_mssql_portable::ID).then(|| {
        let mut sql = crate::config_check::alter_database(&wording.server().database);
        sql.fragment(frag::FORCE_PARAMETERIZATION);
        SuggestedSql::advice(AdviceSql::from_fragment(frag::PARAMETERIZATION_GUIDANCE).concat(sql.build()))
    })
}

/// `(@p0 nvarchar(7),@p1 int)SELECT …` as (declaration, statement), the way Query Store keeps a parameterized text.
fn split_declaration(text: &str) -> (Option<&str>, &str) {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('(') || !trimmed[1..].trim_start().starts_with('@') {
        return (None, text);
    }
    let mut depth = 0usize;
    for (i, c) in trimmed.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (Some(&trimmed[1..i]), trimmed[i + 1..].trim_start());
                }
            }
            _ => {}
        }
    }
    (None, text)
}

pub fn statement_body(text: &str) -> &str {
    split_declaration(text).1
}

/// SQL Server's own parameterization names parameters by number (`@1`, `@2`): the application sent literals.
fn auto_parameterized(declaration: &str) -> bool {
    declaration
        .split(',')
        .any(|d| d.trim().strip_prefix('@').is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit())))
}

/// A string or number literal in a statement (outside names, parameters and `TOP (n)`).
fn has_literals(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            return true;
        }
        if c == '[' {
            while i < chars.len() && chars[i] != ']' {
                i += 1;
            }
        } else if c.is_ascii_digit() {
            let prev = i.checked_sub(1).map(|p| chars[p]);
            let in_name = prev.is_some_and(|p| p.is_ascii_alphanumeric() || matches!(p, '_' | '@' | '#' | '$'));
            let before: String = chars[..i].iter().collect();
            let top = before.trim_end().trim_end_matches('(').trim_end().ends_with("top");
            if !in_name && !top {
                return true;
            }
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '.') {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeQueryIdentity, workload::family::RecordedWork};
    use std::collections::BTreeMap;

    fn named<T: for<'v> From<&'v str>>(fields: &[(&str, &str)]) -> BTreeMap<String, T> {
        fields.iter().map(|(name, value)| ((*name).to_owned(), (*value).into())).collect()
    }

    fn identify<T>(
        qualifiers: &[(&str, &str)],
        context: &[(&str, &str)],
        text: Option<&str>,
        read: impl Fn(Option<StatementIdentity<'_>>) -> T,
    ) -> T {
        let query = NativeQueryIdentity { query_id: "7".into(), qualifiers: named(qualifiers) };
        let context = named(context);
        let work = RecordedWork::nothing();
        read(QueryStoreStatements.identify(&RecordedQuery {
            query: &query,
            context: &context,
            text,
            plans: vec![],
            work,
        }))
    }

    const QUERY: [(&str, &str); 3] =
        [("query_hash", "00000000000000AB"), ("object_id", "12"), ("context_settings_id", "3")];

    #[test]
    fn a_query_is_told_apart_by_its_batch_object_parameters_and_settings() {
        let context =
            [("statement_sql_handle", "09AB"), ("batch_sql_handle", "02CD"), ("object_name", "sales.add_order")];
        identify(&QUERY, &context, Some("(@id int)UPDATE orders SET paid=1 WHERE id=@id"), |identity| {
            let identity = identity.unwrap();
            assert_eq!(identity.hash, StatementHash::OfTables("00000000000000AB"));
            assert_eq!(identity.text_key, TextKey::Recorded("09AB"));
            assert_eq!(identity.text, Some("UPDATE orders SET paid=1 WHERE id=@id"));
            let differences = [
                (FamilyDifference::Batch, "02CD"),
                (FamilyDifference::Object, "12"),
                (FamilyDifference::Parameters, "@id int"),
                (FamilyDifference::Settings, "3"),
            ];
            assert_eq!(identity.told_apart_by, BTreeMap::from(differences));
            assert_eq!((identity.object, identity.level), (Some("sales.add_order"), CallLevel::NotRecorded));
        });
    }

    #[test]
    fn a_hidden_name_says_which_right_shows_it() {
        let context = [("object_lookup", "SELECT OBJECT_NAME(12)"), ("object_lookup_right", "VIEW DEFINITION")];
        identify(&QUERY, &context, None, |identity| {
            let identity = identity.unwrap();
            let lookup = identity.object_lookup.unwrap();
            assert_eq!((lookup.command.as_str(), lookup.permission.as_str()), (context[0].1, context[1].1));
            assert_eq!(identity.object, None);
        });
        identify(&QUERY, &[("object_name", "sales.add_order")], None, |identity| {
            assert!(identity.unwrap().object_lookup.is_none());
        });
    }

    #[test]
    fn a_missing_batch_handle_means_none_only_when_the_handles_were_read() {
        let batch = |context: &[(&str, &str)]| {
            identify(&QUERY, context, None, |identity| {
                let identity = identity.unwrap();
                (
                    identity.told_apart_by.get(&FamilyDifference::Batch).map(ToString::to_string),
                    identity.text_key == TextKey::Missing,
                )
            })
        };
        assert_eq!(batch(&[("statement_sql_handle", "09AB")]), (Some(String::new()), false));
        assert_eq!(batch(&[]), (None, true));
    }

    #[test]
    fn unknown_parameters_are_not_the_same_as_none() {
        let parameters = |text| {
            identify(&QUERY, &[], text, |identity| {
                identity.unwrap().told_apart_by.get(&FamilyDifference::Parameters).map(ToString::to_string)
            })
        };
        assert_eq!(parameters(Some("SELECT total FROM orders")), Some(String::new()));
        assert_eq!(parameters(None), None);
    }

    #[test]
    fn a_query_without_a_hash_is_no_known_statement() {
        assert!(identify(&QUERY[1..], &[], Some("SELECT 1"), |identity| identity.is_none()));
    }

    #[test]
    fn only_a_statement_without_values_shows_the_types_its_application_declared() {
        let declared = |body: &str| matches!(sample_split(&format!("(@p0 int){body}")), SampleSplit::Declarations(_));
        assert!(declared("SELECT total FROM orders2 WHERE id = @p0"), "a digit in a name");
        assert!(declared("SELECT TOP (10) total FROM orders WHERE id = @p0"));
        assert!(!declared("SELECT total FROM orders WHERE id = @p0 AND kind = 5"));
        assert!(!declared("SELECT total FROM orders WHERE id = @p0 AND kind = 'open'"));
    }
}
