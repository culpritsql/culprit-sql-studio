//! Portable models and shared primitives for Culprit. The ownership derive is compiled on the host.

pub mod engine_owners;
pub mod error;
pub mod error_detail;
pub mod format;
pub mod i18n;
pub mod limits;

pub use engine_owners::{EngineOwners, OwnerVisitor, OwnerWalkError, OwnerWalkResult};
pub use error::{Error, ErrorCode, ErrorDetail, Result};
pub use format::span_when;
pub use i18n::LocalizedText;
