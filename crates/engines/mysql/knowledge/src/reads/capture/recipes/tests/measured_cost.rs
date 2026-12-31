//! Holds each approval against what `dev/mysql_read_cost.py` measured on a server of the same release.
use super::*;
use culprit_model::releases::Release as MeasuredRelease;
use culprit_protocol::measured_cost::{
    Approved, Measured, entries, fault, mistaken_approvals, statements_fingerprint, without_an_origin,
};
use without_numbers::WITHOUT_NUMBERS;

mod without_numbers;

/// What was measured on each release. A read can send other statements to each of them.
const MEASURED: &[(&str, &[u32], &str)] = &[
    ("mysql-8.0", &[8, 0], include_str!("../measured_cost/mysql-8.0.json")),
    ("mysql-8.4", &[8, 4], include_str!("../measured_cost/mysql-8.4.json")),
    ("mariadb-10.6", &[10, 6], include_str!("../measured_cost/mariadb-10.6.json")),
    ("mariadb-10.11", &[10, 11], include_str!("../measured_cost/mariadb-10.11.json")),
    ("mariadb-11.8", &[11, 8], include_str!("../measured_cost/mariadb-11.8.json")),
];

/// The name of a release here and in the script, whichever of its versions a read needs.
fn file_of(release: &Release) -> String {
    let version = release.first_version();
    let (numbers, _) = version.rsplit_once('.').unwrap();
    format!("{}-{numbers}", release.flavor().name().to_ascii_lowercase())
}

/// Every approved release has numbers of its own, so nothing here compares a release of MySQL with one of MariaDB.
fn measured_as(name: &str) -> MeasuredRelease {
    let of = |(name, numbers, _): &(&'static str, &'static [u32], &str)| MeasuredRelease { name, numbers };
    MEASURED.iter().map(of).find(|release| release.name == name).unwrap_or_else(|| panic!("no file for {name}"))
}

/// What the collector sends once the read is approved. The script measures the newest version of a release, and an earlier
/// one can have another word for the same statement.
fn sends(read: &ReadDeclaration, release: &str) -> String {
    let (product, numbers) = release.split_once('-').unwrap();
    let suffix = if product == "mariadb" { "-MariaDB" } else { "" };
    let version = format!("{numbers}.99{suffix}");
    let server = Server { flavor: Flavor::of_version(&version), version: &version };
    statements_fingerprint(&read.statements(server).unwrap())
}

fn files() -> Vec<Measured> {
    MEASURED.iter().map(|(name, _, text)| (measured_as(name), serde_json::from_str(text).unwrap())).collect()
}

#[test]
fn every_approved_read_has_numbers_of_the_statements_that_it_sends() {
    let of = |read: &ReadDeclaration, release| {
        let release = file_of(release);
        (measured_as(&release), sends(read, &release))
    };
    let approved: Vec<_> = DECLARED
        .iter()
        .filter(|read| read.is_guarded())
        .map(|read| Approved { id: read.id, sends: read.approved.iter().map(|release| of(read, release)).collect() })
        .collect();
    assert!(!approved.is_empty());
    let mistakes = mistaken_approvals(&approved, &files(), WITHOUT_NUMBERS);
    assert_eq!(mistakes, [""; 0], "measure with dev/mysql_read_cost.py");
}

#[test]
fn every_number_belongs_to_a_declared_read_and_says_where_it_was_measured() {
    let releases: Vec<_> = measured::EVERY.iter().map(file_of).collect();
    assert_eq!(MEASURED.iter().map(|(release, ..)| *release).collect::<Vec<_>>(), releases);
    for (MeasuredRelease { name: release, .. }, file) in files() {
        assert_eq!(without_an_origin(&file), [""; 0], "{release}");
        for (id, entry) in entries(&file) {
            let read = DECLARED.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("nobody declares {id}"));
            assert_eq!(fault(id, &sends(read, release), Some(&entry)), None, "on {release}");
        }
    }
}

/// Otherwise the numbers of a read that isn't approved yet would be about other statements than those that it sends later.
#[test]
fn an_approval_changes_nothing_in_the_statements_that_were_measured() {
    for read in DECLARED {
        let with = |approved| ReadDeclaration { approved, ..*read };
        for (release, ..) in MEASURED {
            assert_eq!(sends(&with(measured::NONE), release), sends(&with(measured::EVERY), release), "{}", read.id);
        }
    }
}

#[test]
#[ignore = "asked by dev/mysql_read_cost.py"]
fn says_what_each_read_sends() {
    let release = std::env::var("CULPRIT_READ_COST_RELEASE").unwrap();
    for read in DECLARED {
        println!("STATEMENTS {} {}", read.id, sends(read, &release));
    }
}
