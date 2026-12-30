//! Bounded investigation of a specifically selected committed capture. Native manifests and immutable projection
//! indexes establish trust; a warehouse row never becomes an arbitrary Snapshot or a claim of current state.
mod copies;
mod damaged;
pub use damaged::{DamagedRowSet, intact};
mod decode;
mod domain;
pub use domain::{ArchivedCopy, DefinitionRequest, EvidenceDomain};
mod definition_links;
pub use definition_links::EvidenceDefinitionLink;
mod fleet;
mod hydration;
mod incidents;
#[cfg(test)]
mod projection_tests;
mod reader;
mod resource_hint;
mod resources;
mod response_bytes;
#[cfg(test)]
mod test_support;
mod types;
mod window_analyses;
mod window_arrival;
mod window_parts;

pub use fleet::{FleetDiscoveryPage, FleetResourceQuery};
pub use hydration::Originals;
pub use incidents::{
    IncidentCandidateCursor, IncidentCandidateHint, IncidentCandidatePosition, IncidentCandidateSelection,
    IncidentDiscoveryPage, IncidentDiscoveryRequest, MAX_INCIDENT_CANDIDATE_PAGE_ROWS,
};
pub use reader::EvidenceReader;
pub use resource_hint::matches_resource_hint;
pub use resources::{
    MAX_SERVERS_OF_A_DATABASE, PublishedResourceClock, PublishedResourceContent, PublishedResourceHint,
    PublishedResourceQuery, ResourceDiscoveryPage, resource_namespace_id,
};
pub use types::*;
pub use window_analyses::{CountedWindow, ListedAnalysis, WindowAnalyses};
pub use window_arrival::{ArrivedInterval, HISTORY_LOOKBACK_DAYS, RECENT_INTERVALS, WindowArrival};
pub use window_parts::{MAX_WINDOW_PARTS, WindowParts, WindowPartsQuery};

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use decode::record as decode_fixture_record;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use hydration::restore as restore_fixture_payloads;
