//! Typed capture framing and session settlement over portable model values.

mod admission;
mod archive_metrics;
mod archive_selector;
mod budget;
mod capture;
mod custody;
mod delivery;
mod file_feed;
mod incident_read;
mod outbox;
mod published_resources;
mod range_domain;
mod request;
mod session;
mod stream;
mod subject;
pub mod synthesis_archived_advice;
mod synthesis_catalog;
mod synthesis_contract;
pub mod synthesis_output_budget;
mod warehouse_artifact;
mod warehouse_fleet;
mod warehouse_projection;
mod warehouse_window;

pub use admission::{CollectionAdmissionRecord, CollectionAdmissionStatus, ConnectionTestKind, SourceAdmissionRoute};
pub use archive_metrics::{
    CollectedEvidenceMetrics, DecodedProjection, EvidenceGap, EvidenceGapReason, MAX_DERIVED_OUTPUT_BYTES,
};
pub use archive_selector::{IncidentDatabaseSelector, IncidentTarget};
pub use budget::CollectionBudget;
pub use capture::{
    CapturedRead, CapturedReadFields, CollectionDescription, CollectionDescriptionFields, CollectionReadFields,
    EngineTypes, MAX_CURSOR_BYTES, ObservationFrame, Sample, SourceCompletionFields,
};
pub use custody::*;
pub use delivery::{DeliveryBacklog, DeliveryEntry, DeliveryPhase, QuarantineCounts};
pub use file_feed::{FileFeedPosition, FileFeedRange};
pub use incident_read::*;
pub use outbox::*;
pub use published_resources::*;
pub use range_domain::{RangeDomain, StreamAdvance};
pub use request::{
    CollectionRequest, CollectionRequestFields, Dataset, DatasetFields, MAX_HISTORY_WINDOW_SECONDS, Selection,
    SelectionFields,
};
pub use session::{SettledSession, SourceShutdown, confirm_shutdown};
pub use stream::{TelemetrySemantics, TelemetryStream};
pub use subject::{
    CollectionSubject, CollectionTarget, NativeReadContext, ObservationReadContext, SourcePartition, scoped_id,
};
pub use synthesis_catalog::{CatalogCandidate, CatalogHeads};
pub use synthesis_contract::{
    CollectedAnalysisRecord, CollectedEvidenceContext, MAX_SYNTHESIS_CAPTURES, MeaningKey, OperationalDomain,
    OperationalMeaning, OperationalRows, OperationalWindow, ReportInput, ReportParts, SelectedOriginals,
    SynthesisBackend, SynthesisRequest, assemble_report, verify_originals,
};
pub use warehouse_artifact::*;
pub use warehouse_fleet::*;
pub use warehouse_projection::*;
pub use warehouse_window::*;

pub use culprit_model::{error_detail::CollectionStop, ids::SourceId};

fn valid_key(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn invalid_page() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod custody_tests;
#[cfg(test)]
mod tests;
