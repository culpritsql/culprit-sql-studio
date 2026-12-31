//! The servers that a built-in approval covers. Every release that Microsoft still maintains is one of them, also one that is
//! newer than this build of Culprit. The limits of a read are the same on all of them: `measured_cost.json` has the numbers of
//! the measured releases, and the tests of the rows hold the limits against each of them.
use crate::SqlServerVersion;
use culprit_model::{
    Result,
    error::SourceRefusal,
    releases::{Release, Releases},
};

const SQL_SERVER_2017: Release = Release { name: "2017", numbers: &[14] };
const RELEASES: &[Release] = &[
    SQL_SERVER_2017,
    Release { name: "2019", numbers: &[15] },
    Release { name: "2022", numbers: &[16] },
    Release { name: "2025", numbers: &[17] },
];
const MAINTAINED: Releases = Releases::Since(SQL_SERVER_2017);
/// Microsoft renews these by itself, so they are always maintained.
const MANAGED: [&str; 2] = ["Azure SQL Database", "Azure SQL Managed Instance"];

/// The releases that the collector polls by itself, by the names that a person knows.
pub fn approved() -> Vec<String> {
    let own = MAINTAINED.among(RELEASES).map(|release| format!("SQL Server {}", release.name));
    own.chain(MANAGED.map(str::to_owned)).collect()
}

pub fn is_approved(server: SqlServerVersion) -> bool {
    let edition = server.engine_edition();
    edition.is_managed() || edition.is_boxed() && MAINTAINED.covers(&[server.major.get()])
}

/// Refuse any other release by its name.
pub fn require_approved(server: SqlServerVersion) -> Result<()> {
    if is_approved(server) {
        return Ok(());
    }
    let approved = approved();
    let approved: Vec<_> = approved.iter().map(String::as_str).collect();
    Err(SourceRefusal::unapproved_release(&server.product(), &approved).into_error())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(edition: i64, major: u32) -> SqlServerVersion {
        SqlServerVersion::from_native(edition, major).unwrap()
    }

    /// Nobody is refused because no one has measured the release yet.
    #[test]
    fn every_maintained_release_is_approved_and_an_older_one_is_refused_by_its_name() {
        for edition in [2, 3, 4] {
            for major in [14, 15, 16, 17, 18, 25] {
                assert!(require_approved(server(edition, major)).is_ok(), "{edition} {major}");
            }
            for (major, name) in [(11, "SQL Server 2012"), (12, "SQL Server 2014"), (13, "SQL Server 2016")] {
                let refused = require_approved(server(edition, major)).unwrap_err();
                let approved = ["SQL Server 2017", "SQL Server 2019", "SQL Server 2022", "SQL Server 2025"];
                let expected = SourceRefusal::unapproved_release(name, &[&approved[..], &MANAGED[..]].concat());
                assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
            }
        }
    }

    #[test]
    fn a_managed_database_is_approved_whatever_version_it_says_and_another_product_never() {
        for (edition, major) in [(5, 12), (5, 17), (5, 18), (8, 12), (8, 16), (8, 18)] {
            assert!(is_approved(server(edition, major)), "{edition} {major}");
        }
        for (edition, major) in [(1, 16), (6, 16), (11, 16)] {
            assert!(!is_approved(server(edition, major)), "{edition} {major}");
        }
    }

    #[test]
    fn the_documentation_names_the_approved_releases() {
        const DOCS: &str = include_str!("../../../../../../docs/collector.md");
        let (oldest, [database, instance]) = (SQL_SERVER_2017.name, MANAGED);
        let sentence =
            format!("**The collector polls by itself on:** SQL Server {oldest} and later, {database} and {instance}.");
        let docs = DOCS.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(docs.contains(&sentence), "docs/collector.md needs this sentence: {sentence}");
    }
}
