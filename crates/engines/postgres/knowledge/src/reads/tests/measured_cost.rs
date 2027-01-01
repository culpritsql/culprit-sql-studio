//! Holds each approval against what `dev/postgres_read_cost.py` measured on a server of the same release.
use super::*;
use crate::family::{
    declared::test_support::{measured, mistaken_costs, sends},
    sql_lint::orders_by_a_constant,
};

/// What was measured on each release. A read can send other statements to each of them. PostgreSQL 19 has no numbers yet, so
/// it gets the limits of 18.
const MEASURED: &[(&str, &str)] = &[
    ("14", include_str!("../measured_cost/14.json")),
    ("15", include_str!("../measured_cost/15.json")),
    ("16", include_str!("../measured_cost/16.json")),
    ("17", include_str!("../measured_cost/17.json")),
    ("18", include_str!("../measured_cost/18.json")),
];

#[test]
fn every_approval_has_numbers_of_the_statements_that_it_sends() {
    assert!(READS.iter().any(Declared::is_guarded));
    let mistakes = mistaken_costs(&PRODUCT, READS, &measured(&PRODUCT, MEASURED));
    assert_eq!(mistakes, [""; 0], "measure with dev/postgres_read_cost.py");
}

/// Some questions need a view that came with a later release. A schedule sends its reads to all of them.
#[test]
fn every_scheduled_read_has_statements_for_every_release() {
    for read in READS.iter().filter(|read| read.purpose == RecipePurpose::Baseline) {
        for release in RELEASES {
            assert!(read.statements(&version_of(release)).is_ok(), "{} on {}", read.id, release.name);
        }
    }
}

/// The server refuses such a statement, and only some releases and some logins get to it.
#[test]
fn no_statement_orders_its_rows_by_a_constant() {
    for read in READS {
        for release in RELEASES {
            for sql in read.statements(&version_of(release)).into_iter().flatten() {
                assert!(!orders_by_a_constant(&sql), "{} on {}: {sql}", read.id, release.name);
            }
        }
    }
}

/// A server without its own settings has 64 places for the locks of each connection. The script measures against this number,
/// so a larger one here would let a read take the places of others without a word.
#[test]
fn no_read_may_have_more_locks_than_a_server_plans_for_one_connection() {
    assert!(Read::ALL.iter().all(|read| read.most_locks().own == 64));
    let shares = Read::ALL.iter().filter(|read| read.most_locks().one_of.is_some());
    assert_eq!(shares.map(|read| read.declared().id).collect::<Vec<_>>(), ["postgres.sequences"]);
}

#[test]
#[ignore = "asked by dev/postgres_read_cost.py"]
fn says_what_each_read_sends() {
    let release = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap();
    let release = RELEASES.iter().find(|known| known.name == release).expect("a known release");
    for read in Read::ALL.iter().filter(|read| read.declared().statements(&version_of(release)).is_ok()) {
        let id = read.declared().id;
        println!("STATEMENTS {id} {}", sends(&PRODUCT, read.declared(), release));
        let LockLimit { own, one_of } = read.most_locks();
        println!("LOCKS {id} {own}{}", one_of.map(|share| format!(" and 1 of {share}")).unwrap_or_default());
    }
}
