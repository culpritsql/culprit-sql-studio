//! Native error records retain their source vocabulary. A captured row is neither a current pressure assessment
//! nor a globally unique incident; connection numbers without a generation never establish a query owner.
#[cfg(test)]
use super::{};

mod mssql;
pub use culprit_mysql_knowledge::native_failures::error_log::*;
pub use culprit_postgres_knowledge::native_failures::log::*;
pub use mssql::*;

#[cfg(test)]
mod tests;
