//! Bind each guarded source to its own SQL and resolved driver versions.
mod drivers;
use crate::{
    connect::{Flavor, SESSION_SETUP, session_timeout_sql},
    read::{AUTOCOMMIT, VERSION},
};
use culprit_model::Result;
use culprit_mysql_knowledge::{read_request::ReadDeclaration, reads::session::statement_limit};
use culprit_protocol::declared_read_fingerprint;

#[cfg(test)]
use culprit_mysql_knowledge::reads::capture::profile::supported;

pub fn compiled_read_signature(declaration: &ReadDeclaration) -> Result<String> {
    let limit = statement_limit(&declaration.budget());
    // Hash the request SQL, before the driver adds per-session cancellation markers.
    let mut statements = vec![VERSION.to_owned(), AUTOCOMMIT.to_owned()];
    statements
        .extend(SESSION_SETUP.iter().flat_map(|line| [Some(line.sql), line.unmarked]).flatten().map(str::to_owned));
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        statements.push(session_timeout_sql(flavor, limit));
    }
    statements.extend(declaration.guarded_templates()?);
    Ok(declared_read_fingerprint(drivers::DRIVERS, &[], statements.iter().map(String::as_str)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_profile_admits_only_the_supported_release_families() {
        for (flavor, version) in [
            (Flavor::Mysql, "8.4.6"),
            (Flavor::Mysql, "8.0.46"),
            (Flavor::Mariadb, "10.6.24-MariaDB-ubu2204"),
            (Flavor::Mariadb, "10.11.15-MariaDB-ubu2204"),
            (Flavor::Mariadb, "11.8.9-MariaDB-ubu2404"),
            (Flavor::Mariadb, "5.5.5-11.8.3-MariaDB"),
        ] {
            assert!(supported(flavor, version));
        }
        for (flavor, version) in [
            (Flavor::Mysql, "5.7.44"),
            (Flavor::Mysql, "8.3.0"),
            (Flavor::Mysql, "9.0.1"),
            (Flavor::Mysql, "8.4.1-1"),
            (Flavor::Mariadb, "11.4.9-MariaDB"),
            (Flavor::Mariadb, "11.8.9"),
            (Flavor::Mysql, "8.4"),
            (Flavor::Mysql, ""),
        ] {
            assert!(!supported(flavor, version));
        }
    }
}
