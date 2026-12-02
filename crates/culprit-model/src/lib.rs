//! Portable models and shared primitives for Culprit. This foundation has no workspace dependencies.

pub mod error;
pub mod error_detail;
pub mod format;
pub mod i18n;
pub mod limits;

pub use error::{Error, ErrorCode, ErrorDetail, Result};
pub use format::span_when;
pub use i18n::LocalizedText;
