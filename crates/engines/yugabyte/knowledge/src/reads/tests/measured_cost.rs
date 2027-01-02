//! What `dev/yugabyte_read_cost.py` measured on a cluster of the same release.
use super::*;
use crate::family::{
    declared::test_support::{measured, mistaken_costs, sends, too_slow},
    sql_lint::{limits_without_an_order, orders_by_a_constant},
};
use culprit_protocol::declared_reads::Approval as Approved;

/// What was measured on each release. A read can send other statements to each of them.
const MEASURED: &[(&str, &str)] = &[
    ("2025.2", include_str!("../measured_cost/2025.2.json")),
    ("2026.1", include_str!("../measured_cost/2026.1.json")),
];

#[test]
fn every_approval_says_what_was_measured_of_its_statements() {
    assert_eq!(mistaken_costs(&PRODUCT, DECLARED, &measured(&PRODUCT, MEASURED)), [""; 0]);
}

/// Whoever reads the declaration sees that one of its statements can take longer than half a second, and when.
#[test]
fn no_read_with_a_slow_statement_is_approved_as_if_it_had_none() {
    let measured = measured(&PRODUCT, MEASURED);
    let mut slow = too_slow(&measured);
    let without_reason =
        |id: &str| DECLARED.iter().any(|read| read.id == id && matches!(read.approval, Approved::Measured(_)));
    slow.retain(|(id, _)| without_reason(id));
    assert_eq!(slow, []);
}

/// Its leader ends a parallel worker with a signal. If that reaches a thread that may not handle it, the server ends all
/// sessions of the node and starts again, so a read of ours that runs by itself never has one. The number counts the leader.
/// <https://github.com/yugabyte/yugabyte-db/blob/2025.2/src/yb/yql/pggate/ybc_pggate.cc>
#[test]
fn no_measured_read_starts_a_parallel_worker() {
    for (release, file) in measured(&PRODUCT, MEASURED) {
        for (id, read) in file["reads"].as_object().unwrap() {
            for (size, cost) in read["sizes"].as_object().unwrap() {
                assert_eq!(cost["workers"], 1, "{id} on {}, {size}", release.name);
            }
        }
    }
}

/// The server refuses such a statement, and only some releases and some logins get to it.
#[test]
fn no_statement_orders_its_rows_by_a_constant() {
    for read in DECLARED {
        for release in RELEASES {
            for sql in read.statements(&(PRODUCT.example)(release)).unwrap() {
                assert!(!orders_by_a_constant(&sql), "{} on {}: {sql}", read.id, release.name);
            }
        }
    }
}

/// What the query of a limit without an order says, and why nothing is missing that somebody could need.
const ORDER_IS_NO_MATTER: &[(&str, &str)] = &[
    (" FROM pg_inherits inh ", "a partition has one parent"),
    (" WHERE pid=", "a process has one row"),
    (" WHERE p.pid=", "a process builds one index at a time"),
    ("THEN 'temp-file-", "it's no limit, but the word for one in quotes"),
    ("SELECT query::text AS query FROM ", "entries with the same ID have the same text"),
    (
        "(false) s WHERE s.dbid=",
        "the statements with the most work are chosen by a condition, and the read says how many there are",
    ),
];

/// Above its limit, a list without an order has any rows. On a small server nobody notices.
#[test]
fn every_limit_has_an_order_or_a_reason() {
    use crate::{catalog_scan, docdb, plan_capture, statements};
    use culprit_yugabyte_portable::PROFILE;
    let declared = DECLARED
        .iter()
        .flat_map(|read| RELEASES.iter().flat_map(|release| read.statements(&(PRODUCT.example)(release)).unwrap()));
    let scan = [
        catalog_scan::tables_sql(10),
        catalog_scan::indexes_sql(10),
        catalog_scan::properties_sql(10),
        catalog_scan::sizes_sql(10),
        docdb::database_epochs_sql(42, 10),
        docdb::index_usage_sql(true, 10).unwrap(),
        docdb::plan_history_sql(true, docdb::Visibility::AllStatistics, 42, 10).unwrap(),
        docdb::resources_sql(10),
        plan_capture::retained_plans_sql(42, false, 10, 1024).unwrap(),
        plan_capture::stored_plan_sql(true, 42).unwrap(),
        statements::own_statement_sql(&statements::statement_relation(true, None, &PROFILE).unwrap()),
    ];
    let all: Vec<_> = declared.chain(scan).collect();
    let unordered: BTreeSet<_> = all.iter().flat_map(|sql| limits_without_an_order(sql)).collect();
    let is_known = |query: &&&str| ORDER_IS_NO_MATTER.iter().any(|(says, _)| query.contains(says));
    assert_eq!(unordered.iter().filter(|query| !is_known(query)).collect::<Vec<_>>(), [&""; 0]);
    for (says, reason) in ORDER_IS_NO_MATTER {
        assert!(unordered.iter().any(|query| query.contains(says)), "no statement needs this any more: {reason}");
    }
}

#[test]
#[ignore = "asked by dev/yugabyte_read_cost.py"]
fn says_what_each_read_sends() {
    let series = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap();
    let release = RELEASES.iter().find(|release| release.name == series).expect("a known release");
    for read in DECLARED {
        println!("STATEMENTS {} {}", read.id, sends(&PRODUCT, read, release));
    }
}
