//! MySQL and MariaDB native facts (`MysqlFact`).

/// The facts of a scan, by the names that MySQL gives them.
pub use culprit_mysql_knowledge::facts::scan;

/// Bind the owner's native catalog to the host's record, receipt and selected request carriers.
pub type MysqlFact = culprit_mysql_knowledge::facts::rows::FactIn<crate::Observation>;
