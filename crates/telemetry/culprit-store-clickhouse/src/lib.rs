//! ClickHouse analytical delivery with shared preparation, exact receipts and publication ownership.
pub mod catalog;
pub mod client;
#[cfg(feature = "write")]
pub mod deployment;
mod eligibility;
pub mod evidence;
#[cfg(all(test, feature = "write"))]
mod functional;
#[cfg(test)]
#[path = "../../../../tests/support/http.rs"]
mod http_fixture;
#[cfg(feature = "write")]
pub mod ingestion;
pub mod query_assets;
mod registration;
pub use registration::READ;
pub mod response;
pub mod schema;
#[cfg(feature = "write")]
pub mod sink;
#[cfg(feature = "write")]
pub mod write;
#[cfg(feature = "write")]
pub use write::WRITE;
