//! Native configuration observations keep scope, pending values and default provenance separate from display.
use super::{Deserialize, Serialize, TS};
mod context;
mod mssql;
mod mysql;
mod postgres;
pub use context::{NativeSettingsContext, NativeSettingsFormat};
pub use mssql::{CapturedPoolSettingsRead, RecordedPoolSettingsRead};
