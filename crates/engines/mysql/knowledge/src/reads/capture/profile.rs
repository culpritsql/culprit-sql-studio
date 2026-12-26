//! Policy callbacks fence the same connection at the native acquisition boundaries.
use crate::reads::{Flavor, native::metadata::Metadata, session::SessionHost};
use culprit_model::{Result, error::SourceRefusal};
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

/// One release of a product, by the first two numbers of its version, from its first version that a read can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    flavor: Flavor,
    major: u32,
    minor: u32,
    from: u32,
}

/// The oldest first, and one product after the other.
pub type Releases = &'static [Release];

/// The releases that a read was run on, next to the others here: it was complete, it named the same rows, and it took the
/// server no more time. Any other release is refused, and the refusal names these.
pub mod measured {
    use super::{Flavor, Release, Releases};

    pub(super) const MYSQL_8_0: Release = Release { flavor: Flavor::Mysql, major: 8, minor: 0, from: 0 };
    pub(super) const MYSQL_8_4: Release = Release { flavor: Flavor::Mysql, major: 8, minor: 4, from: 0 };
    /// These two have `server_uid`, which names the server, only since the version here.
    pub(super) const MARIADB_10_6: Release = Release { flavor: Flavor::Mariadb, major: 10, minor: 6, from: 19 };
    pub(super) const MARIADB_10_11: Release = Release { flavor: Flavor::Mariadb, major: 10, minor: 11, from: 9 };
    pub(super) const MARIADB_11_8: Release = Release { flavor: Flavor::Mariadb, major: 11, minor: 8, from: 0 };

    pub const EVERY: Releases = &[MYSQL_8_0, MYSQL_8_4, MARIADB_10_6, MARIADB_10_11, MARIADB_11_8];
    /// MariaDB has no Group Replication.
    pub const MYSQL: Releases = &[MYSQL_8_0, MYSQL_8_4];
    /// The server lists its error log only since 8.0.22.
    pub const MYSQL_ERROR_LOG: Releases = &[Release { from: 22, ..MYSQL_8_0 }, MYSQL_8_4];
    /// No built-in safety policy covers the read. It needs an approval of its own on every release.
    pub const NONE: Releases = &[];
}

impl Release {
    fn covers(self, flavor: Flavor, version: &str) -> bool {
        let version = without_prefix(flavor, version);
        let numeric = match flavor {
            Flavor::Mysql => version,
            Flavor::Mariadb => match version.split_once("-MariaDB") {
                Some((numeric, _)) => numeric,
                None => return false,
            },
        };
        let numbers = numeric.split('.').map(str::parse::<u32>).collect::<std::result::Result<Vec<_>, _>>();
        numbers.is_ok_and(|numbers| {
            matches!(numbers[..], [major, minor, patch]
                if (flavor, major, minor) == (self.flavor, self.major, self.minor) && patch >= self.from)
        })
    }

    pub fn flavor(self) -> Flavor {
        self.flavor
    }

    /// The first version that a read can use, as its server says it.
    pub fn first_version(self) -> String {
        let suffix = if self.flavor == Flavor::Mariadb { "-MariaDB" } else { "" };
        format!("{}.{}.{}{suffix}", self.major, self.minor, self.from)
    }
}

/// "MySQL 8.4", or "MariaDB 10.6 from 10.6.19" if its first versions are left out.
impl std::fmt::Display for Release {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { major, minor, from, .. } = self;
        write!(f, "{} {major}.{minor}", self.flavor.name())?;
        if *from > 0 { write!(f, " from {major}.{minor}.{from}") } else { Ok(()) }
    }
}

/// A read that the collector starts by itself goes only to the releases that it was tested on.
pub fn check_release(approved: Releases, flavor: Flavor, version: &str) -> Result<()> {
    if approved.iter().any(|release| release.covers(flavor, version)) {
        return Ok(());
    }
    let version = without_prefix(flavor, version);
    let version = version.split_once("-MariaDB").map_or(version, |(numbers, _)| numbers);
    let approved: Vec<_> = approved.iter().map(Release::to_string).collect();
    let approved: Vec<_> = approved.iter().map(String::as_str).collect();
    Err(SourceRefusal::unapproved_release(&format!("{} {version}", flavor.name()), &approved).into_error())
}

/// MariaDB puts this in front of its own version for old clients.
fn without_prefix(flavor: Flavor, version: &str) -> &str {
    if flavor == Flavor::Mariadb { version.strip_prefix("5.5.5-").unwrap_or(version) } else { version }
}

/// Whether some read is approved for this server.
pub fn supported(flavor: Flavor, version: &str) -> bool {
    check_release(measured::EVERY, flavor, version).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const APPROVED: Releases = &[measured::MYSQL_8_4, measured::MARIADB_10_6];

    #[test]
    fn a_release_that_was_not_tested_is_named_as_its_product_calls_it() {
        for (flavor, version) in [
            (Flavor::Mysql, "8.4.0"),
            (Flavor::Mariadb, "10.6.19-MariaDB"),
            (Flavor::Mariadb, "5.5.5-10.6.24-MariaDB-ubu2204"),
        ] {
            assert!(check_release(APPROVED, flavor, version).is_ok(), "{version}");
        }
        for (flavor, version, found) in [
            (Flavor::Mysql, "8.0.40", "MySQL 8.0.40"),
            (Flavor::Mysql, "9.4.0", "MySQL 9.4.0"),
            (Flavor::Mysql, "10.6.24", "MySQL 10.6.24"),
            (Flavor::Mariadb, "10.6.18-MariaDB", "MariaDB 10.6.18"),
            (Flavor::Mariadb, "5.5.5-10.11.6-MariaDB-log", "MariaDB 10.11.6"),
        ] {
            let error = check_release(APPROVED, flavor, version).unwrap_err();
            let refusal = SourceRefusal::unapproved_release(found, &["MySQL 8.4", "MariaDB 10.6 from 10.6.19"]);
            assert_eq!(error.diagnostic().unwrap().refusal, Some(refusal));
        }
    }

    #[test]
    fn an_approved_release_begins_with_the_version_that_names_its_server() {
        for release in measured::EVERY {
            let first = release.first_version();
            assert!(release.covers(release.flavor(), &first), "{first}");
            assert!(release.flavor() == Flavor::Mysql || crate::reads::has_mariadb_uid(&first), "{first}");
        }
    }
}
