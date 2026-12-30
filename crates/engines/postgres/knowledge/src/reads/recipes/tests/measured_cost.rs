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

#[test]
#[ignore = "asked by dev/postgres_read_cost.py"]
fn says_what_each_read_sends() {
    let release = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap().parse().unwrap();
    for read in REGISTRATIONS {
        println!("STATEMENTS {} {}", read.id, sends(read, release));
    }
}
