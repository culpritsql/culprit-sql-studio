//! Shared job validation helpers and engine-specific scheduler observations.
use super::*;

mod mssql;
mod mysql;
mod postgres;

pub use mssql::*;
pub use mysql::*;
pub use postgres::*;

pub(in crate::telemetry::jobs) fn oid(value: &str) -> bool {
    counter(value) && value.parse::<u32>().is_ok_and(|value| value > 0)
}
pub(in crate::telemetry::jobs) fn counter(value: &str) -> bool {
    value.parse::<u64>().is_ok_and(|number| number.to_string() == value)
}
pub(in crate::telemetry::jobs) fn label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.contains('\0')
}
pub(in crate::telemetry::jobs) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
