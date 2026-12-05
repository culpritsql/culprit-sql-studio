//! ADX delivery contracts and protocol validation. Provisioning belongs to deployment tooling.
pub mod authentication;
pub mod catalog;
pub mod client;
pub mod control;
#[cfg(feature = "write")]
pub mod deployment;
mod eligibility;
pub mod evidence;
mod http;
#[cfg(feature = "write")]
pub mod ingestion;
pub mod projection;
pub mod query_assets;
mod registration;
pub use registration::READ;
#[cfg(feature = "write")]
pub mod queued;
#[cfg(feature = "write")]
pub mod ready;
pub mod receipts;
pub mod response;
pub mod schema;
#[cfg(feature = "write")]
pub mod sink;
#[cfg(feature = "write")]
pub mod write;
#[cfg(feature = "write")]
pub use write::WRITE;

#[cfg(test)]
#[path = "../../../../tests/support/http.rs"]
mod http_fixture;

#[cfg(feature = "conformance-tests")]
#[doc(hidden)]
pub fn fixture_eligible(
    schema: &schema::Schema,
    selection: culprit_evidence::analytical::semantics::EligibilityScope,
) -> String {
    eligibility::eligible(schema, selection)
}
