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

const APPROVED_RELEASES: &[&str] = &["MySQL 8.4", "MariaDB 11.8"];

/// A read that the collector starts by itself goes only to the releases that it was tested on.
pub fn check_release(flavor: Flavor, version: &str) -> Result<()> {
    if supported(flavor, version) {
        return Ok(());
    }
    let product = if flavor == Flavor::Mariadb { "MariaDB" } else { "MySQL" };
    let version = without_prefix(flavor, version);
    let version = version.split_once("-MariaDB").map_or(version, |(numbers, _)| numbers);
    Err(SourceRefusal::unapproved_release(&format!("{product} {version}"), APPROVED_RELEASES).into_error())
}

/// MariaDB puts this in front of its own version for old clients.
fn without_prefix(flavor: Flavor, version: &str) -> &str {
    if flavor == Flavor::Mariadb { version.strip_prefix("5.5.5-").unwrap_or(version) } else { version }
}

pub fn supported(flavor: Flavor, version: &str) -> bool {
    let version = without_prefix(flavor, version);
    let numeric = match flavor {
        Flavor::Mysql => version,
        Flavor::Mariadb => match version.split_once("-MariaDB") {
            Some((numeric, _)) => numeric,
            None => return false,
        },
    };
    let numbers = numeric.split('.').map(str::parse::<u32>).collect::<std::result::Result<Vec<_>, _>>();
    matches!((flavor, numbers.as_deref()), (Flavor::Mysql, Ok([8, 4, _])) | (Flavor::Mariadb, Ok([11, 8, _])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_that_was_not_tested_is_named_as_its_product_calls_it() {
        for (flavor, version) in [(Flavor::Mysql, "8.4.3"), (Flavor::Mariadb, "5.5.5-11.8.2-MariaDB-ubu2404")] {
            assert!(check_release(flavor, version).is_ok(), "{version}");
        }
        for (flavor, version, found) in [
            (Flavor::Mysql, "8.0.40", "MySQL 8.0.40"),
            (Flavor::Mysql, "9.1.0", "MySQL 9.1.0"),
            (Flavor::Mariadb, "5.5.5-10.11.6-MariaDB-log", "MariaDB 10.11.6"),
        ] {
            let error = check_release(flavor, version).unwrap_err();
            let refusal = SourceRefusal::unapproved_release(found, &["MySQL 8.4", "MariaDB 11.8"]);
            assert_eq!(error.diagnostic().unwrap().refusal, Some(refusal));
        }
    }
}
