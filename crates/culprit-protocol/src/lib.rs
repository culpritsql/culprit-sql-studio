//! Typed capture framing and session settlement over portable model values.

mod admission;
mod budget;
mod capture;
mod request;
mod session;
mod stream;
mod subject;

pub use admission::{CollectionAdmissionRecord, CollectionAdmissionStatus, ConnectionTestKind, SourceAdmissionRoute};
pub use budget::CollectionBudget;
pub use capture::{
    CapturedRead, CapturedReadFields, CollectionDescription, CollectionDescriptionFields, CollectionReadFields,
    EngineTypes, MAX_CURSOR_BYTES, ObservationFrame, Sample, SourceCompletionFields,
};
pub use request::{
    CollectionRequest, CollectionRequestFields, Dataset, DatasetFields, MAX_HISTORY_WINDOW_SECONDS, Selection,
    SelectionFields,
};
pub use session::{SettledSession, SourceShutdown, confirm_shutdown};
pub use stream::{TelemetrySemantics, TelemetryStream};
pub use subject::{CollectionSubject, CollectionTarget, NativeReadContext, ObservationReadContext, SourcePartition};

pub use culprit_model::{error_detail::CollectionStop, ids::SourceId};

fn valid_key(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn invalid_page() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
