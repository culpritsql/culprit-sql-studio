//! Whether the ID of a statement says which tables it uses.
//!
//! The same text on two tables with one name, each in its own schema, had two IDs on the releases 14 to 17 and only one on
//! 18. So a new ID on 18 can stand for statements on different tables, and only its text with all schemas could tell them
//! apart.
use crate::family::recorded_statement::{find, identify};
use culprit_check_kit::recorded_statement::{
    FoundQueries, RecordedName, RecordedPlan, RecordedStatements, SeenRunning, StatementHash, StatementIdentity,
};
use culprit_model::{NativePlanIdentity, NativeValue, workload::family::RecordedQuery};
use std::collections::BTreeMap;

pub struct QueryIds;

/// Saved with the text of a statement: what the server puts into the ID for each table.
const TABLES_IN_ID: &str = "queryid-tables";
const NUMBERS: &str = "numbers";
const NAMES: &str = "names";
const FIRST_VERSION_WITH_NAMES: u32 = 180_000;

pub(crate) fn record_tables_in_id(context: &mut BTreeMap<String, NativeValue>, version: u32) {
    let tables = if version >= FIRST_VERSION_WITH_NAMES { NAMES } else { NUMBERS };
    context.insert(TABLES_IN_ID.into(), tables.into());
}

impl RecordedStatements for QueryIds {
    fn identify<'q>(&self, recorded: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        identify(recorded, |hash| hash_of(hash, recorded.context))
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        Some(&crate::statements::HOURS)
    }

    fn find(&self, seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], _complete: bool) -> FoundQueries {
        find(seen, recorded, |one| hash_of(&one.query.query_id, one.context))
    }

    /// The counters of a statement don't say which plans it had.
    fn plan_of<'p>(&self, _seen: &SeenRunning<'_>, _plan: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

fn hash_of<'q>(hash: &'q str, context: &BTreeMap<String, NativeValue>) -> StatementHash<'q> {
    match context.get(TABLES_IN_ID).and_then(NativeValue::shown) {
        Some(NUMBERS) => StatementHash::OfTables(hash),
        // The schema in which the server looked up the names isn't recorded.
        _ => StatementHash::OfText { hash, schema: None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeQueryIdentity, workload::family::RecordedWork};

    #[test]
    fn an_id_says_which_tables_it_means_only_before_version_18() {
        let query = NativeQueryIdentity { query_id: "-42".into(), qualifiers: BTreeMap::new() };
        let names = StatementHash::OfText { hash: "-42", schema: None };
        let hash = |context: BTreeMap<String, NativeValue>| {
            let recorded = RecordedQuery {
                query: &query,
                context: &context,
                text: None,
                plans: vec![],
                work: RecordedWork::nothing(),
            };
            QueryIds.identify(&recorded).unwrap().hash == names
        };
        for (version, only_names) in [(140_025, false), (179_999, false), (180_000, true), (180_006, true)] {
            let mut context = BTreeMap::new();
            record_tables_in_id(&mut context, version);
            assert_eq!(hash(context), only_names, "{version}");
        }
        assert!(hash(BTreeMap::new()), "nobody recorded it");
    }
}
