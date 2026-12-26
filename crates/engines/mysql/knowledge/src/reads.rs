//! Native reads and what they share: the server's product, what its release can answer, and row access.

use culprit_model::{EngineOwners, Result, version_at_least};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use self::capture::recipes::rights;
use crate::invalid;

pub mod acquire;
pub mod capture;
pub mod native;
pub mod session;
pub mod sources;
#[cfg(any(test, feature = "native-test-support"))]
pub mod testing;
pub mod variables;

pub const GALERA_SOURCE: &str = "mariadb-galera";
pub const GROUP_REPLICATION_SOURCE: &str = "mysql-group-replication";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum Flavor {
    Mysql,
    Mariadb,
}

impl Flavor {
    /// From `VERSION()`: MariaDB says so (`11.8.9-MariaDB-ubu2404`, `10.11.6-MariaDB-log`).
    pub fn of_version(version: &str) -> Flavor {
        if version.to_ascii_lowercase().contains("mariadb") { Flavor::Mariadb } else { Flavor::Mysql }
    }

    pub(crate) fn product(self) -> &'static culprit_model::ProductDescriptor {
        match self {
            Flavor::Mysql => &culprit_mysql_portable::PRIMARY_PRODUCT,
            Flavor::Mariadb => &culprit_mysql_portable::MARIADB_PRODUCT,
        }
    }

    pub fn name(self) -> &'static str {
        self.product().label
    }

    /// What the declarations of the rights call this server.
    pub(crate) fn platforms(self) -> &'static [&'static str] {
        match self {
            Flavor::Mysql => &[rights::MYSQL],
            Flavor::Mariadb => &[rights::MARIADB],
        }
    }

    pub fn version_at_least(self, version: &str, minimum: [u32; 3]) -> bool {
        version_at_least(
            if self == Self::Mariadb { version.strip_prefix("5.5.5-").unwrap_or(version) } else { version },
            minimum,
        )
    }

    /// An answer can then count its rows beside them, also those that a limit cuts off.
    pub fn has_window_functions(self, version: &str) -> bool {
        self.version_at_least(version, if self == Self::Mariadb { [10, 2, 0] } else { [8, 0, 0] })
    }
}

pub fn has_mariadb_uid(version: &str) -> bool {
    let version = version.strip_prefix("5.5.5-").unwrap_or(version);
    const BACKPORTS: [[u32; 3]; 7] =
        [[10, 5, 26], [10, 6, 19], [10, 11, 9], [11, 1, 6], [11, 2, 5], [11, 4, 3], [11, 5, 2]];
    culprit_model::version_at_least(version, [11, 6, 1])
        || BACKPORTS.iter().any(|minimum| {
            culprit_model::version_at_least(version, *minimum)
                && !culprit_model::version_at_least(version, [minimum[0], minimum[1] + 1, 0])
        })
}

pub fn member_expression(flavor: Flavor, version: &str) -> &'static str {
    match flavor {
        Flavor::Mysql => "@@GLOBAL.server_uuid",
        Flavor::Mariadb if has_mariadb_uid(version) => "@@GLOBAL.server_uid",
        Flavor::Mariadb => "NULL",
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ServerFeatures<'a> {
    pub flavor: Flavor,
    pub version: &'a str,
    pub performance_schema: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    Available,
    Unsupported,
}

#[derive(Clone, Copy, Debug)]
pub enum AvailabilityRule {
    StatementHistogram,
    GroupReplication,
    Galera,
    Jobs,
}
impl AvailabilityRule {
    pub fn available(self, features: ServerFeatures<'_>) -> Availability {
        use AvailabilityRule::*;
        let mysql = features.flavor == Flavor::Mysql;
        let supports = match self {
            StatementHistogram => {
                mysql && features.performance_schema && version_at_least(features.version, [8, 0, 19])
            }
            GroupReplication => mysql && features.performance_schema && version_at_least(features.version, [5, 7, 17]),
            Galera => !mysql && has_mariadb_uid(features.version),
            Jobs if mysql => version_at_least(features.version, [5, 7, 0]),
            Jobs => has_mariadb_uid(features.version),
        };
        if supports { Availability::Available } else { Availability::Unsupported }
    }
}

/// Strict binary-driver fields keep an absent column distinct from native NULL.
pub trait NativeEvidenceRow {
    fn has_column(&self, field: &str) -> bool;
    fn unsigned(&self, field: &str) -> Result<Option<u64>>;
    fn native_text(&self, field: &str) -> Result<Option<String>>;
}

/// Forgiving row access for interactive and scan projections where servers vary in column formatting.
pub trait ScanRow: NativeEvidenceRow {
    fn text(&self, field: &str) -> Option<String>;
    fn first_text(&self) -> Option<String>;
    fn number(&self, field: &str) -> Option<f64>;
    fn flag(&self, field: &str) -> bool;
    fn string(&self, field: &str) -> String {
        self.text(field).unwrap_or_default()
    }
}

pub(crate) fn row_text(row: &impl NativeEvidenceRow, field: &str) -> Result<String> {
    row.native_text(field)?.filter(|value| !value.is_empty()).ok_or_else(invalid)
}

pub(crate) fn row_integer(row: &impl NativeEvidenceRow, field: &str) -> Result<u64> {
    row.unsigned(field)?.ok_or_else(invalid)
}

pub(crate) fn row_flag(row: &impl NativeEvidenceRow, field: &str) -> Result<bool> {
    match row_integer(row, field)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid()),
    }
}

pub(crate) fn row_enabled(row: &impl NativeEvidenceRow, field: &str) -> Result<bool> {
    match row_text(row, field)?.as_str() {
        "YES" => Ok(true),
        "NO" => Ok(false),
        _ => Err(invalid()),
    }
}
