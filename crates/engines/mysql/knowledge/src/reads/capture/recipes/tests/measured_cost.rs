//! Holds each approval against what `dev/mysql_read_cost.py` measured on a server of the same release.
use super::*;
use crate::reads::capture::profile;
use culprit_model::releases::Release as MeasuredRelease;
use culprit_protocol::measured_cost::{
    Approved, Measured, entries, fault, mistaken_approvals, statements_fingerprint, without_an_origin,
};
use without_numbers::WITHOUT_NUMBERS;

mod without_numbers;

/// What was measured on each release. A read can send other statements to each of them. A release without a file gets the
/// limits of the nearest one of its product.
const MEASURED: &[(Flavor, MeasuredRelease, &str)] = &[
    (Flavor::Mysql, measured("8.0", &[8, 0]), include_str!("../measured_cost/mysql-8.0.json")),
    (Flavor::Mysql, measured("8.4", &[8, 4]), include_str!("../measured_cost/mysql-8.4.json")),
    (Flavor::Mysql, measured("9.7", &[9, 7]), include_str!("../measured_cost/mysql-9.7.json")),
    (Flavor::Mariadb, measured("10.11", &[10, 11]), include_str!("../measured_cost/mariadb-10.11.json")),
    (Flavor::Mariadb, measured("11.8", &[11, 8]), include_str!("../measured_cost/mariadb-11.8.json")),
];

const fn measured(name: &'static str, numbers: &'static [u32]) -> MeasuredRelease {
    MeasuredRelease { name, numbers }
}

/// What the collector sends once the read is approved. The script measures the newest version of a release, and an earlier
/// one can have another word for the same statement.
fn sends(read: &ReadDeclaration, flavor: Flavor, release: &str) -> String {
    let suffix = if flavor == Flavor::Mariadb { "-MariaDB" } else { "" };
    let version = format!("{release}.99{suffix}");
    statements_fingerprint(&read.statements(Server { flavor, version: &version }).unwrap())
}

fn files_of(product: Flavor) -> Vec<Measured> {
    let own = MEASURED.iter().filter(|(flavor, ..)| *flavor == product);
    own.map(|(_, release, text)| (*release, serde_json::from_str(text).unwrap())).collect()
}

/// A release of MySQL never gets the limits of one of MariaDB, so each product is asked about by itself.
#[test]
fn every_approved_read_has_numbers_of_the_statements_that_it_sends() {
    let mut unneeded: BTreeSet<_> = WITHOUT_NUMBERS.iter().flat_map(|(_, reads)| reads.iter().copied()).collect();
    for product in [Flavor::Mysql, Flavor::Mariadb] {
        let of = |read: &ReadDeclaration| {
            let known = read.approved.known().filter(|known| known.flavor == product);
            let sends = known.map(|known| (known.release, sends(read, product, known.release.name))).collect();
            Approved { id: read.id, sends }
        };
        let approved: Vec<_> = DECLARED.iter().map(of).filter(|read| !read.sends.is_empty()).collect();
        assert!(!approved.is_empty());
        let here: Vec<_> = approved.iter().map(|read| read.id).collect();
        let without: Vec<Vec<_>> = WITHOUT_NUMBERS
            .iter()
            .map(|(_, reads)| reads.iter().copied().filter(|read| here.contains(read)).collect())
            .collect();
        let without: Vec<_> =
            WITHOUT_NUMBERS.iter().zip(&without).map(|((why, _), reads)| (*why, reads.as_slice())).collect();
        let mistakes = mistaken_approvals(&approved, &files_of(product), &without);
        assert_eq!(mistakes, [""; 0], "measure {} with dev/mysql_read_cost.py", product.name());
        unneeded.retain(|read| !here.contains(read));
    }
    assert_eq!(unneeded, BTreeSet::new(), "nobody approves these any more. Take them off the list");
}

#[test]
fn every_number_belongs_to_a_declared_read_and_says_where_it_was_measured() {
    for product in [Flavor::Mysql, Flavor::Mariadb] {
        for (release, file) in files_of(product) {
            let name = format!("{} {}", product.name(), release.name);
            assert_eq!(without_an_origin(&file), [""; 0], "{name}");
            for (id, entry) in entries(&file) {
                let read = DECLARED.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("nobody declares {id}"));
                assert_eq!(fault(id, &sends(read, product, release.name), Some(&entry)), None, "on {name}");
            }
        }
    }
}

/// Otherwise the numbers of a read that isn't approved yet would be about other statements than those that it sends later.
#[test]
fn an_approval_changes_nothing_in_the_statements_that_were_measured() {
    for read in DECLARED {
        let with = |approved| ReadDeclaration { approved, ..*read };
        for (product, release, _) in MEASURED {
            let sent = |approved| sends(&with(approved), *product, release.name);
            assert_eq!(sent(profile::Approved::NONE), sent(profile::Approved::EVERY), "{}", read.id);
        }
    }
}

#[test]
#[ignore = "asked by dev/mysql_read_cost.py"]
fn says_what_each_read_sends() {
    let asked = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap();
    let (product, release) = asked.split_once('-').unwrap();
    let product = if product == "mariadb" { Flavor::Mariadb } else { Flavor::Mysql };
    for read in DECLARED {
        println!("STATEMENTS {} {}", read.id, sends(read, product, release));
    }
}
