//! What `dev/yugabyte_read_cost.py` measured on a cluster of the same release.
use super::*;
use crate::family::sql_lint::orders_by_a_constant;
use culprit_protocol::measured_cost::{Measured, entries, fault, statements_fingerprint, without_an_origin};

/// What was measured on each release. A read can send other statements to each of them. YugabyteDB 2025.2 has no numbers yet,
/// so it gets the limits of 2026.1.
const MEASURED: &[(&str, &str)] = &[("2026.1", include_str!("../measured_cost/2026.1.json"))];

fn known(series: &str) -> &'static Release {
    RELEASES.iter().find(|release| release.name == series).expect("a known release")
}

fn sends(read: &Registration, release: &Release) -> String {
    statements_fingerprint(&read.statements(&example(release)).unwrap())
}

fn files() -> Vec<Measured> {
    MEASURED.iter().map(|(series, text)| (*known(series), serde_json::from_str(text).unwrap())).collect()
}

#[test]
fn every_number_belongs_to_a_declared_read_and_says_where_it_was_measured() {
    for (release, file) in files() {
        assert_eq!(without_an_origin(&file), [""; 0], "{}", release.name);
        for (id, entry) in entries(&file) {
            let read =
                REGISTRATIONS.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("nobody declares {id}"));
            assert_eq!(fault(id, &sends(read, &release), Some(&entry)), None, "on {}", release.name);
        }
    }
}

/// The server refuses such a statement, and only some releases and some logins get to it.
#[test]
fn no_statement_orders_its_rows_by_a_constant() {
    for read in REGISTRATIONS {
        for release in RELEASES {
            for sql in read.statements(&example(release)).unwrap() {
                assert!(!orders_by_a_constant(&sql), "{} on {}: {sql}", read.id, release.name);
            }
        }
    }
}

#[test]
#[ignore = "asked by dev/yugabyte_read_cost.py"]
fn says_what_each_read_sends() {
    let series = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap();
    for read in REGISTRATIONS {
        println!("STATEMENTS {} {}", read.id, sends(read, known(&series)));
    }
}
