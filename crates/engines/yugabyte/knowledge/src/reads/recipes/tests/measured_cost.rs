//! What `dev/yugabyte_read_cost.py` measured on a cluster of the same release.
use super::*;
use crate::family::sql_lint::orders_by_a_constant;
use culprit_protocol::measured_cost::{Measured, entries, fault, statements_fingerprint, without_an_origin};

/// What was measured on each release. A read can send other statements to each of them.
const MEASURED: &[(&str, &str)] = &[("2026.1", include_str!("../measured_cost/2026.1.json"))];

fn sends(read: &Registration, series: &str) -> String {
    let release = measured::NEWEST.iter().find(|release| release.series == series).expect("a release that is approved");
    statements_fingerprint(&read.statements(&example(release)).unwrap())
}

fn files() -> Vec<Measured> {
    MEASURED.iter().map(|(series, text)| ((*series).to_owned(), serde_json::from_str(text).unwrap())).collect()
}

#[test]
fn every_number_belongs_to_a_declared_read_and_says_where_it_was_measured() {
    for (series, file) in files() {
        assert_eq!(without_an_origin(&file), [""; 0], "{series}");
        for (id, entry) in entries(&file) {
            let read =
                REGISTRATIONS.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("nobody declares {id}"));
            assert_eq!(fault(id, &sends(read, &series), Some(&entry)), None, "on {series}");
        }
    }
}

/// The server refuses such a statement, and only some releases and some logins get to it.
#[test]
fn no_statement_orders_its_rows_by_a_constant() {
    for read in REGISTRATIONS {
        for release in measured::NEWEST {
            for sql in read.statements(&example(release)).unwrap() {
                assert!(!orders_by_a_constant(&sql), "{} on {}: {sql}", read.id, release.series);
            }
        }
    }
}

#[test]
#[ignore = "asked by dev/yugabyte_read_cost.py"]
fn says_what_each_read_sends() {
    let series = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap();
    for read in REGISTRATIONS {
        println!("STATEMENTS {} {}", read.id, sends(read, &series));
    }
}
