//! Published observations are historical archive metadata, never a configured fleet or current native authority.
pub use culprit_protocol::{
    MAX_PUBLISHED_RESOURCE_PAGE_ROWS, PublishedResourceCoverage, PublishedResourceCursor, PublishedResourceGap,
    PublishedResourcePosition, PublishedResourceRequest, PublishedResourceSelector, PublishedResourceTime,
    PublishedResourceWindow,
};

pub type PublishedResources = culprit_protocol::PublishedResources<crate::telemetry::TelemetryCollection>;
pub type PublishedDatabaseResource = culprit_protocol::PublishedDatabaseResource<crate::telemetry::TelemetryCollection>;
#[cfg(test)]
mod tests;
