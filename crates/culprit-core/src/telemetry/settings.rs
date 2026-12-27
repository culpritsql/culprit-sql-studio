//! Native configuration observations keep scope, pending values and default provenance separate from display.
use super::{Deserialize, Serialize, TS};
mod captured;
mod context;
pub use captured::{CapturedPoolSettingsRead, RecordedPoolSettingsRead};
pub use context::{NativeSettingsContext, NativeSettingsFormat};
