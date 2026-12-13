//! Published observations are historical archive metadata, never a configured fleet or current native authority.

pub type PublishedResources = culprit_protocol::PublishedResources<crate::telemetry::TelemetryCollection>;
pub type PublishedDatabaseResource = culprit_protocol::PublishedDatabaseResource<crate::telemetry::TelemetryCollection>;
#[cfg(test)]
mod tests;
