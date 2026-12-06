//! Shared job validation helpers and engine-specific scheduler observations.
use super::{CollectionStop, Error};

mod mssql;
mod mysql;
mod postgres;

pub use mssql::*;
pub use mysql::*;
pub use postgres::*;

pub(in crate::telemetry::jobs) fn label(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.contains('\0')
}
pub(in crate::telemetry::jobs) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
