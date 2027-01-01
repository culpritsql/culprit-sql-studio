//! What `dev/yugabyte_read_cost.py` measured on a cluster of the same release.
use super::*;
use crate::family::{
    declared::test_support::{measured, mistaken_costs, sends},
    sql_lint::orders_by_a_constant,
};

/// What was measured on each release. A read can send other statements to each of them.
const MEASURED: &[(&str, &str)] = &[
    ("2025.2", include_str!("../measured_cost/2025.2.json")),
    ("2026.1", include_str!("../measured_cost/2026.1.json")),
];

#[test]
fn every_approval_says_what_was_measured_of_its_statements() {
    assert_eq!(mistaken_costs(&PRODUCT, DECLARED, &measured(&PRODUCT, MEASURED)), [""; 0]);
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

#[test]
#[ignore = "asked by dev/yugabyte_read_cost.py"]
fn says_what_each_read_sends() {
    let series = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap();
    let release = RELEASES.iter().find(|release| release.name == series).expect("a known release");
    for read in DECLARED {
        println!("STATEMENTS {} {}", read.id, sends(&PRODUCT, read, release));
    }
}
