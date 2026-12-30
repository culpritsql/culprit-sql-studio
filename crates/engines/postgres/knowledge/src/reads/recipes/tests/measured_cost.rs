//! Holds each approval against what `dev/postgres_read_cost.py` measured on a server of the same release.
use super::*;
use culprit_protocol::measured_cost::{
    Approved, Measured, entries, fault, mistaken_approvals, statements_fingerprint, without_an_origin,
};
use without_numbers::WITHOUT_NUMBERS;

mod without_numbers;

/// What was measured on each release. A read can send other statements to each of them.
const MEASURED: &[(u32, &str)] = &[
    (14, include_str!("../measured_cost/14.json")),
    (15, include_str!("../measured_cost/15.json")),
    (16, include_str!("../measured_cost/16.json")),
    (17, include_str!("../measured_cost/17.json")),
    (18, include_str!("../measured_cost/18.json")),
];

fn sends(read: &Registration, release: u32) -> String {
    statements_fingerprint(&read.statements(release * 10_000).unwrap())
}

fn files() -> Vec<Measured> {
    MEASURED.iter().map(|(release, text)| (release.to_string(), serde_json::from_str(text).unwrap())).collect()
}

#[test]
fn every_approved_read_has_numbers_of_the_statements_that_it_sends() {
    let approved: Vec<_> = REGISTRATIONS
        .iter()
        .filter(|read| read.is_guarded())
        .map(|read| Approved {
            id: read.id,
            sends: read.approved.iter().map(|release| (release.to_string(), sends(read, *release))).collect(),
        })
        .collect();
    assert!(!approved.is_empty());
    let mistakes = mistaken_approvals(&approved, &files(), WITHOUT_NUMBERS);
    assert_eq!(mistakes, [""; 0], "measure with dev/postgres_read_cost.py");
}

#[test]
fn every_number_belongs_to_a_declared_read_and_says_where_it_was_measured() {
    for ((release, _), (_, file)) in MEASURED.iter().zip(files()) {
        assert_eq!(without_an_origin(&file), [""; 0], "{release}");
        for (id, entry) in entries(&file) {
            let read =
                REGISTRATIONS.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("nobody declares {id}"));
            assert_eq!(fault(id, &sends(read, *release), Some(&entry)), None, "on {release}");
        }
    }
}

/// Some questions need a view that came with a later release. A schedule sends its reads to all of them.
#[test]
fn every_scheduled_read_has_statements_for_every_release() {
    for read in REGISTRATIONS.iter().filter(|read| read.purpose == RecipePurpose::Baseline) {
        for release in measured::EVERY {
            assert!(read.statements(release * 10_000).is_ok(), "{} on {release}", read.id);
        }
    }
}

/// The server refuses such a statement, and only some releases and some logins get to it.
#[test]
fn no_statement_orders_its_rows_by_a_constant() {
    for read in REGISTRATIONS {
        for release in measured::EVERY {
            for sql in read.statements(release * 10_000).into_iter().flatten() {
                for constant in ["true", "false", "NULL", "''"] {
                    for before in [",", "ORDER BY "] {
                        let key = format!("{before}{constant} DESC");
                        assert!(!sql.contains(&key), "{} on {release} has `{key}`: {sql}", read.id);
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "asked by dev/postgres_read_cost.py"]
fn says_what_each_read_sends() {
    let release: u32 = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap().parse().unwrap();
    for read in REGISTRATIONS.iter().filter(|read| read.statements(release * 10_000).is_ok()) {
        println!("STATEMENTS {} {}", read.id, sends(read, release));
        let LockLimit { own, one_of } = read.most_locks();
        println!("LOCKS {} {own}{}", read.id, one_of.map(|share| format!(" and 1 of {share}")).unwrap_or_default());
    }
}
