//! Policy callbacks fence the same connection at the native acquisition boundaries.
use crate::reads::{Flavor, native::metadata::Metadata, session::SessionHost};
use culprit_model::{
    Result,
    error::SourceRefusal,
    releases::{Release, Releases},
};
use culprit_mysql_portable::version::release_numbers;
use culprit_protocol::NativeReadContext;

pub trait CaptureProfile: Sync {
    fn verify_metadata(&self, metadata: &Metadata) -> Result<()>;
    fn bind_native(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()>;
    fn verify_final(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()>;
}

pub trait CaptureHost: SessionHost {
    fn profile(&self) -> Option<&dyn CaptureProfile>;
    fn check_profile(&self) -> Result<()>;
}

const fn release(name: &'static str, numbers: &'static [u32]) -> Release {
    Release { name, numbers }
}

/// The releases that the statements are written for, the oldest first. A later one gets those of the last.
const MYSQL: &[Release] = &[release("8.0", &[8, 0]), release("8.4", &[8, 4]), release("9.7", &[9, 7])];
const MARIADB: &[Release] = &[
    release("10.6", &[10, 6]),
    release("10.11", &[10, 11]),
    release("11.4", &[11, 4]),
    release("11.8", &[11, 8]),
    release("12.3", &[12, 3]),
];

/// Where a schedule may start a read. The two products count their releases apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approved {
    mysql: Releases,
    mariadb: Releases,
}

impl Approved {
    /// On every release, except those before the first one here. They would get statements that no policy signs.
    pub const EVERY: Self = Self { mysql: Releases::Since(MYSQL[0]), mariadb: Releases::Since(MARIADB[0]) };
    /// MariaDB has no Group Replication.
    pub const MYSQL: Self = Self { mariadb: Releases::NONE, ..Self::EVERY };
    /// MySQL has neither Galera nor this thread pool.
    pub const MARIADB: Self = Self { mysql: Releases::NONE, ..Self::EVERY };
    /// The server lists its error log only since 8.0.22.
    pub const MYSQL_ERROR_LOG: Self = Self { mysql: Releases::Since(release("8.0.22", &[8, 0, 22])), ..Self::MYSQL };
    /// No built-in safety policy covers the read. It needs an approval of its own on every server.
    pub const NONE: Self = Self { mysql: Releases::NONE, mariadb: Releases::NONE };

    pub fn is_empty(self) -> bool {
        self == Self::NONE
    }

    pub fn covers(self, flavor: Flavor, version: &str) -> bool {
        // Some builds of MariaDB don't have the ID that tells one server from another.
        let has_an_id = flavor == Flavor::Mysql || crate::reads::has_mariadb_uid(version);
        has_an_id && release_numbers(flavor.product(), version).is_some_and(|numbers| self.of(flavor).covers(&numbers))
    }

    fn of(self, flavor: Flavor) -> Releases {
        match flavor {
            Flavor::Mysql => self.mysql,
            Flavor::Mariadb => self.mariadb,
        }
    }

    /// Whether only the other product has what the read asks for.
    fn is_of_the_other(self, flavor: Flavor) -> bool {
        !self.is_empty() && self.of(flavor) == Releases::NONE
    }

    /// The covered ones among the known releases, MySQL's first.
    pub fn known(self) -> impl Iterator<Item = KnownRelease> {
        let known = [(Flavor::Mysql, MYSQL), (Flavor::Mariadb, MARIADB)];
        let known =
            known.into_iter().flat_map(|(flavor, releases)| releases.iter().map(move |release| (flavor, *release)));
        known.filter_map(move |(flavor, release)| {
            let suffix = if flavor == Flavor::Mariadb { "-MariaDB" } else { "" };
            let mut versions = (0..100).map(|build| format!("{}.{build}{suffix}", release.name));
            let first_version = versions.find(|version| self.covers(flavor, version))?;
            Some(KnownRelease { flavor, release, first_version })
        })
    }
}

/// A release that the statements are written for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownRelease {
    pub flavor: Flavor,
    pub release: Release,
    /// The first version that the read can go to, as its server says it.
    pub first_version: String,
}

/// "MySQL 8.4", or "MariaDB 10.6 from 10.6.19" if its first versions are left out.
impl std::fmt::Display for KnownRelease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.flavor.name(), self.release.name)?;
        let first = self.first_version.trim_end_matches("-MariaDB");
        if first.ends_with(".0") { Ok(()) } else { write!(f, " from {first}") }
    }
}

/// Refuses a server that a read of the schedule can't go to, with the known releases that it can go to.
pub fn check_release(approved: Approved, flavor: Flavor, version: &str) -> Result<()> {
    if approved.covers(flavor, version) {
        return Ok(());
    }
    if approved.is_of_the_other(flavor) {
        return Err(SourceRefusal::NOT_OFFERED.into_error());
    }
    let version = without_prefix(flavor, version);
    let version = version.split_once("-MariaDB").map_or(version, |(numbers, _)| numbers);
    let known: Vec<_> = approved.known().map(|release| release.to_string()).collect();
    let known: Vec<_> = known.iter().map(String::as_str).collect();
    Err(SourceRefusal::unapproved_release(&format!("{} {version}", flavor.name()), &known).into_error())
}

/// MariaDB puts this in front of its own version for old clients.
fn without_prefix(flavor: Flavor, version: &str) -> &str {
    if flavor == Flavor::Mariadb { version.strip_prefix("5.5.5-").unwrap_or(version) } else { version }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_goes_to_every_release_since_the_first_known_one() {
        for (flavor, version) in [
            (Flavor::Mysql, "8.0.46"),
            (Flavor::Mysql, "8.3.0"),
            (Flavor::Mysql, "9.7.0"),
            (Flavor::Mysql, "99.0.0"),
            (Flavor::Mysql, "8.0.46-0ubuntu0.24.04.3"),
            (Flavor::Mysql, "8.0.36-28"),
            (Flavor::Mysql, "8.0.36-commercial"),
            (Flavor::Mariadb, "10.6.24-MariaDB-ubu2204"),
            (Flavor::Mariadb, "11.4.9-MariaDB"),
            (Flavor::Mariadb, "10.11.13-MariaDB-0ubuntu0.24.04.1"),
            (Flavor::Mariadb, "10.6.27-23-MariaDB-enterprise-log"),
            (Flavor::Mariadb, "5.5.5-11.8.3-MariaDB"),
            (Flavor::Mariadb, "99.0.0-MariaDB"),
        ] {
            assert!(check_release(Approved::EVERY, flavor, version).is_ok(), "{version}");
        }
        for (flavor, version) in [
            (Flavor::Mysql, "5.7.44"),
            (Flavor::Mysql, "5.7.44-log"),
            (Flavor::Mysql, "8.0.11-TiDB-v7.5.0"),
            (Flavor::Mysql, "8.4"),
            (Flavor::Mysql, ""),
            (Flavor::Mariadb, "10.5.29-MariaDB"),
            // It has no `server_uid` yet.
            (Flavor::Mariadb, "10.11.8-MariaDB-0ubuntu0.24.04.1"),
            (Flavor::Mariadb, "11.8.9"),
        ] {
            assert!(check_release(Approved::EVERY, flavor, version).is_err(), "{version}");
        }
        assert!(Approved::NONE.is_empty() && Approved::NONE.known().next().is_none());
    }

    #[test]
    fn a_refusal_names_the_server_and_the_known_releases_that_the_read_can_go_to() {
        let every = [
            "MySQL 8.0",
            "MySQL 8.4",
            "MySQL 9.7",
            "MariaDB 10.6 from 10.6.19",
            "MariaDB 10.11 from 10.11.9",
            "MariaDB 11.4 from 11.4.3",
            "MariaDB 11.8",
            "MariaDB 12.3",
        ];
        let error_log = ["MySQL 8.0 from 8.0.22", "MySQL 8.4", "MySQL 9.7"];
        for (approved, flavor, version, found, known) in [
            (Approved::EVERY, Flavor::Mysql, "5.7.44", "MySQL 5.7.44", &every[..]),
            (Approved::EVERY, Flavor::Mysql, "8.0.30-Vitess", "MySQL 8.0.30-Vitess", &every),
            (Approved::EVERY, Flavor::Mariadb, "5.5.5-10.11.6-MariaDB-log", "MariaDB 10.11.6", &every),
            (Approved::MYSQL_ERROR_LOG, Flavor::Mysql, "8.0.21", "MySQL 8.0.21", &error_log),
        ] {
            let refused = check_release(approved, flavor, version).unwrap_err();
            let expected = SourceRefusal::unapproved_release(found, known);
            assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
        }
    }

    #[test]
    fn a_read_that_only_the_other_product_has_is_not_missing_on_a_server() {
        for (approved, flavor, version) in [
            (Approved::MYSQL, Flavor::Mariadb, "11.8.9-MariaDB"),
            (Approved::MYSQL_ERROR_LOG, Flavor::Mariadb, "10.5.29-MariaDB"),
            (Approved::MARIADB, Flavor::Mysql, "8.4.13"),
        ] {
            let refused = check_release(approved, flavor, version).unwrap_err();
            assert_eq!(refused.diagnostic().unwrap().refusal, Some(SourceRefusal::NOT_OFFERED));
        }
        let refused = check_release(Approved::NONE, Flavor::Mariadb, "11.8.9-MariaDB").unwrap_err();
        assert!(!refused.diagnostic().unwrap().is_not_offered(), "nobody has approved it on any server");
    }
}
