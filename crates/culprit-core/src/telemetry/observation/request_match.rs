//! Bind the installed native request and observation to the shared admission rules.
use super::{CollectionDescription, Result, SourceObservation};
use crate::telemetry::CollectionRequest;

impl CollectionDescription {
    pub fn matches_request(&self, request: &CollectionRequest) -> Result<()> {
        SourceObservation::matches_request(self, request)
    }
}

#[cfg(test)]
mod tests;
