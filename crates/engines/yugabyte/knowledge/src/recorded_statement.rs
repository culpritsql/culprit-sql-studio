//! How a node of YugabyteDB names a statement, and whose hours its counters are.
//!
//! The releases so far are based on PostgreSQL 11 and 15. Those put the numbers of the tables into the ID of a statement, so
//! two statements with one ID use the same tables. All nodes of a cluster have the same tables, and so the same IDs.
use crate::family::recorded_statement::{find, identify};
use culprit_check_kit::recorded_statement::{
    FoundQueries, RecordedName, RecordedPlan, RecordedStatements, SeenRunning, StatementHash, StatementIdentity,
};
use culprit_model::{NativePlanIdentity, workload::family::RecordedQuery};
use culprit_protocol::{CountedHistory, CountedNumbers, CountedSource};

pub struct QueryIds;

/// Every node counts only what ran on itself, so each one has hours of its own. It keeps its ID when it's restarted.
static HOURS: CountedSource = CountedSource {
    name: crate::statements::SOURCE,
    history: CountedHistory::of_server,
    numbers: CountedNumbers::SinceReadBefore,
};

impl RecordedStatements for QueryIds {
    fn identify<'q>(&self, recorded: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        identify(recorded, StatementHash::OfTables)
    }

    fn counted_source(&self) -> Option<&'static CountedSource> {
        Some(&HOURS)
    }

    fn find(&self, seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], _complete: bool) -> FoundQueries {
        find(seen, recorded, |one| StatementHash::OfTables(&one.query.query_id))
    }

    /// The counters of a statement don't say which plans it had.
    fn plan_of<'p>(&self, _seen: &SeenRunning<'_>, _plan: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statements::node_member;
    use culprit_model::{NativeQueryIdentity, workload::family::RecordedWork};
    use culprit_protocol::SourcePartition;
    use std::collections::BTreeMap;

    const NODES: [&str; 2] = ["0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"];

    #[test]
    fn a_statement_has_one_name_on_all_nodes() {
        let context = BTreeMap::new();
        let query = |node: &str| NativeQueryIdentity {
            query_id: "-42".into(),
            qualifiers: [("database_oid", "16384"), ("node", node), ("userid", "10")]
                .map(|(name, value)| (name.into(), value.into()))
                .into(),
        };
        let queries = NODES.map(query);
        let [one, other] = queries.each_ref().map(|query| {
            let (text, work) = (Some("SELECT total FROM orders WHERE id = $1"), RecordedWork::nothing());
            QueryIds.identify(&RecordedQuery { query, context: &context, text, plans: vec![], work }).unwrap()
        });
        assert_eq!(one.hash, StatementHash::OfTables("-42"));
        assert_eq!((&one.hash, &one.told_apart_by), (&other.hash, &other.told_apart_by));
    }

    #[test]
    fn each_node_has_hours_of_its_own_that_go_on_after_a_restart() {
        let read = |node, epoch: &str| {
            (HOURS.history)(&SourcePartition::InstanceLocal { member: node_member(node), epoch: Some(epoch.into()) })
        };
        let known = read(NODES[0], "first start").unwrap();
        assert_eq!(known, read(NODES[0], "second start").unwrap());
        let other = read(NODES[1], "first start").unwrap();
        assert_ne!(known.population, other.population);
        assert_eq!(known.query_ids, other.query_ids);
        assert!(read("", "first start").is_err());
    }
}
