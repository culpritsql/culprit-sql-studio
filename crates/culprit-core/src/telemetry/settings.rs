//! Native configuration observations keep scope, pending values and default provenance separate from display.
use super::{Deserialize, Serialize, TS};
mod context;
mod mssql;
mod mysql;
mod postgres;
pub use context::{NativeSettingsContext, NativeSettingsFormat};
pub use mssql::{
    CapturedPoolSettingsRead, RecordedPoolSettingsRead, mssql_pool_settings_membership,
    validate_mssql_pool_settings_read,
};
pub use postgres::PostgresSettingsRead;
