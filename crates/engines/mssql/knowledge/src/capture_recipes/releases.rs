//! The servers that a built-in approval covers. Every release that Microsoft still maintains is one of them, also one that is
//! newer than this build of Culprit. `measured_cost.json` has the numbers of SQL Server 2022, and a release that nobody has
//! measured gets the same limits. Only the question about who blocks whom has a shorter list.
use crate::SqlServerVersion;
use culprit_model::{
    Result,
    error::SourceRefusal,
    releases::{Release, Releases},
};

const SQL_SERVER_2017: Release = Release { name: "2017", numbers: &[14] };
const SQL_SERVER_2022: Release = Release { name: "2022", numbers: &[16] };
const RELEASES: &[Release] = &[
    SQL_SERVER_2017,
    Release { name: "2019", numbers: &[15] },
    SQL_SERVER_2022,
    Release { name: "2025", numbers: &[17] },
];
const MAINTAINED: Releases = Releases::Since(SQL_SERVER_2017);
/// On the others it reads more from disk or writes more to the log than its row says, and nobody has agreed to that yet. An
/// incident there names whom the poll saw, and says that this release isn't asked for more.
const ASKED_WHO_BLOCKS: Releases = Releases::Only(&[SQL_SERVER_2022]);
/// Microsoft renews these by itself, so they are always maintained.
const MANAGED: [&str; 2] = ["Azure SQL Database", "Azure SQL Managed Instance"];

/// The names of these releases, as a person knows them.
fn names(releases: Releases) -> Vec<String> {
    let own = releases.among(RELEASES).map(|release| format!("SQL Server {}", release.name));
    own.chain(MANAGED.map(str::to_owned)).collect()
}

fn covers(releases: Releases, server: SqlServerVersion) -> bool {
    let edition = server.engine_edition();
    edition.is_managed() || edition.is_boxed() && releases.covers(&[server.major.get()])
}

/// Refuse any other release by its name.
fn require(releases: Releases, server: SqlServerVersion) -> Result<()> {
    if covers(releases, server) {
        return Ok(());
    }
    let approved = names(releases);
    let approved: Vec<_> = approved.iter().map(String::as_str).collect();
    Err(SourceRefusal::unapproved_release(&server.product(), &approved).into_error())
}

/// The releases that the collector polls by itself.
pub fn approved() -> Vec<String> {
    names(MAINTAINED)
}

pub fn is_approved(server: SqlServerVersion) -> bool {
    covers(MAINTAINED, server)
}

pub fn require_approved(server: SqlServerVersion) -> Result<()> {
    require(MAINTAINED, server)
}

/// The same for the question about who blocks whom.
pub fn require_approved_to_ask_who_blocks(server: SqlServerVersion) -> Result<()> {
    require(ASKED_WHO_BLOCKS, server)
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
            assert!(require_approved_to_ask_who_blocks(server(edition, major)).is_ok(), "{edition} {major}");
        }
        for (edition, major) in [(1, 16), (6, 16), (11, 16)] {
            assert!(!is_approved(server(edition, major)), "{edition} {major}");
        }
    }

    #[test]
    fn only_the_measured_release_is_asked_who_blocks_whom_until_somebody_agrees_to_what_it_costs_on_the_others() {
        assert!(require_approved_to_ask_who_blocks(server(3, 16)).is_ok());
        for (major, name) in [(14, "SQL Server 2017"), (15, "SQL Server 2019"), (17, "SQL Server 2025")] {
            let refused = require_approved_to_ask_who_blocks(server(3, major)).unwrap_err();
            let expected = SourceRefusal::unapproved_release(name, &["SQL Server 2022", MANAGED[0], MANAGED[1]]);
            assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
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
