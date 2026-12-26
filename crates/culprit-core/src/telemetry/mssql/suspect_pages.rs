//! Editable native page history is a retained snapshot, never a current integrity assessment or event feed.
use super::{CollectionDescription, NativeReadContext, Result};
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::{CapturedOperationalRead, SourceObservation};
use crate::{Observation, ObservationBody, observation::DeclaredSample};
use culprit_mssql::suspect_pages::{PageHistorySample, READ, SuspectPageSample, SuspectPagesRead, SuspectPagesScope};
use culprit_protocol::CollectionDescriptionFields;
use culprit_protocol::CollectionStop;

pub fn suspect_page_observation(sample: SuspectPageSample) -> Observation {
    Observation::declared_sample(DeclaredSample::SuspectPages(Box::new(sample)))
}

impl PageHistorySample for Observation {
    fn page_history(&self) -> Option<&SuspectPageSample> {
        let ObservationBody::DeclaredSample(DeclaredSample::SuspectPages(sample)) = &self.body else { return None };
        self.is_valid().then_some(&**sample)
    }
}

pub fn suspect_page_sample(observation: &Observation) -> Result<&SuspectPageSample> {
    observation.page_history().ok_or_else(invalid)
}

/// A selected read's custody envelope supplies the frame and scope, and its original rows supply the samples.
pub fn retained_suspect_pages(
    source: &CollectionDescription,
    rows: &[&Observation],
    read_complete: bool,
) -> Result<SuspectPagesRead> {
    READ.retain(selected_description(source)?, rows.iter().map(|row| suspect_page_sample(row)), read_complete)
}

pub(crate) fn retained_suspect_pages_from_captured(read: &CapturedOperationalRead) -> Result<SuspectPagesRead> {
    if !read.is_valid() {
        return Err(invalid());
    }
    let rows: Vec<_> = read.observations.iter().collect();
    retained_suspect_pages(&read.description, &rows, read.read_complete)
}

pub(crate) fn selected_description(
    source: &CollectionDescription,
) -> Result<CollectionDescriptionFields<SuspectPagesScope>> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(EngineFact::Mssql(MssqlFact::SuspectPagesScope { native_database, database_writable })),
    } = &source.observation
    else {
        return Err(invalid());
    };
    culprit_mssql::suspect_pages::selected_description(source, snapshot, native_database, *database_writable)
}

pub fn suspect_page_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    (READ.selected.context)(&selected_description(source)?)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
