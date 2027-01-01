//! The releases of a database product, and those on which a schedule may start a read. Each engine names its own releases and
//! turns the version text of its servers into numbers.
use crate::{Result, error::SourceRefusal};

/// A release with all its builds. 8.4 has the numbers 8 and 4, and 8.4.3 is one of its builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    /// As its maker writes it: "8.4".
    pub name: &'static str,
    pub numbers: &'static [u32],
}

impl Release {
    fn has(&self, version: &[u32]) -> bool {
        version.starts_with(self.numbers)
    }
}

/// The release whose measured cost stands for a server of this version: the newest one that isn't newer than the server, or
/// the oldest one if the server is older than all of them. `None` if nobody has measured any.
///
/// Releases of two products can't be compared, so the caller hands over those of one. A server that doesn't say its release
/// has no place here.
pub fn nearest_measured<'a>(measured: &'a [Release], version: &[u32]) -> Option<&'a Release> {
    let not_newer = measured.iter().filter(|release| release.numbers <= version);
    not_newer.max_by_key(|release| release.numbers).or_else(|| measured.iter().min_by_key(|release| release.numbers))
}

/// Where a schedule may start a read. No server is refused because nobody has measured its release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Releases {
    /// On every release of the product, also on one that is newer than this build of Culprit.
    Every,
    /// The read needs something that came with this release.
    Since(Release),
    /// Nobody has measured the read on any release. Somebody has approved it for each of these by itself.
    Only(&'static [Release]),
}

impl Releases {
    /// The read needs an approval of its own on every server.
    pub const NONE: Self = Self::Only(&[]);

    pub fn is_empty(self) -> bool {
        self == Self::NONE
    }

    pub fn covers(self, version: &[u32]) -> bool {
        match self {
            Self::Every => true,
            Self::Since(first) => first.numbers <= version,
            Self::Only(releases) => releases.iter().any(|release| release.has(version)),
        }
    }

    /// The covered ones among those that the engine knows.
    pub fn among(self, known: &'static [Release]) -> impl Iterator<Item = &'static Release> {
        known.iter().filter(move |release| self.covers(release.numbers))
    }

    /// Refuses a server that the read can't go to, with the known releases that it can go to.
    pub fn admit(self, product: &str, known: &'static [Release], version: &[u32]) -> Result<()> {
        if self.covers(version) {
            return Ok(());
        }
        let numbers: Vec<_> = version.iter().map(u32::to_string).collect();
        let named: Vec<_> = self.among(known).map(|release| format!("{product} {}", release.name)).collect();
        let named: Vec<_> = named.iter().map(String::as_str).collect();
        Err(SourceRefusal::unapproved_release(&format!("{product} {}", numbers.join(".")), &named).into_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: Release = Release { name: "9.6", numbers: &[9, 6] };
    const MIDDLE: Release = Release { name: "10.6", numbers: &[10, 6] };
    const NEW: Release = Release { name: "10.11", numbers: &[10, 11] };
    const KNOWN: &[Release] = &[OLD, MIDDLE, NEW];

    #[test]
    fn a_server_gets_the_numbers_of_the_newest_measured_release_that_is_not_newer() {
        let nearest = |measured: &'static [Release], version: &[u32]| nearest_measured(measured, version).copied();
        for (version, expected) in [
            (&[9, 6, 4][..], OLD),
            (&[10, 5], OLD),
            (&[10, 6], MIDDLE),
            (&[10, 9, 1], MIDDLE),
            (&[10, 11, 2], NEW),
            (&[11, 0], NEW),
            // Nothing is older than the oldest one, so that has to do.
            (&[8], OLD),
        ] {
            assert_eq!(nearest(KNOWN, version), Some(expected), "{version:?}");
            assert_eq!(nearest(&[NEW, OLD, MIDDLE], version), Some(expected), "in any order: {version:?}");
        }
        assert_eq!(nearest(&[], &[10, 6]), None);
    }

    #[test]
    fn only_a_read_that_needs_a_release_or_has_no_numbers_refuses_a_server() {
        let covered = |releases: Releases| {
            [&[8, 0][..], &[9, 6, 1], &[10, 6, 0], &[10, 7], &[10, 11, 5], &[12, 1]].map(|one| releases.covers(one))
        };
        assert_eq!(covered(Releases::Every), [true; 6]);
        assert_eq!(covered(Releases::Since(MIDDLE)), [false, false, true, true, true, true]);
        assert_eq!(covered(Releases::Only(&[OLD, NEW])), [false, true, false, false, true, false]);
        assert_eq!(covered(Releases::NONE), [false; 6]);
        assert!(Releases::NONE.is_empty() && !Releases::Every.is_empty() && !Releases::Only(&[OLD]).is_empty());
    }

    #[test]
    fn a_refusal_names_the_server_and_the_known_releases_that_the_read_can_go_to() {
        assert!(Releases::Since(MIDDLE).admit("Ship", KNOWN, &[12, 1]).is_ok());
        let refused = Releases::Since(MIDDLE).admit("Ship", KNOWN, &[9, 6]).unwrap_err();
        let expected = SourceRefusal::unapproved_release("Ship 9.6", &["Ship 10.6", "Ship 10.11"]);
        assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
    }
}
