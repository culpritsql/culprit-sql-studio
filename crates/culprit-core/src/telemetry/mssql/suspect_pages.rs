//! Editable native page history is a retained snapshot, never a current integrity assessment or event feed.
use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{CapturedOperationalRead, StateSnapshotDescription};
use crate::{Observation, ObservationBody, observation::DeclaredSample};
use culprit_mssql::suspect_pages::{READ, SuspectPageSample, SuspectPagesRead, SuspectPagesScope};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionDescriptionFields;
use culprit_protocol::CollectionStop;

pub fn suspect_page_observation(sample: SuspectPageSample) -> Observation {
    Observation::declared_sample(DeclaredSample::SuspectPages(Box::new(sample)))
}

pub fn suspect_page_sample(observation: &Observation) -> Result<&SuspectPageSample> {
    match &observation.body {
        ObservationBody::DeclaredSample(DeclaredSample::SuspectPages(sample)) if observation.is_valid() => Ok(sample),
        _ => Err(invalid()),
    }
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
    READ.retain(
        selected_description(&read.description)?,
        read.observations.iter().map(suspect_page_sample),
        read.read_complete,
    )
}

/// The current selected native ID and process are acquisition provenance, not the history row's incarnation.
pub fn suspect_pages_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages))
        && culprit_mssql::suspect_pages::valid_coverage(snapshot.records, &snapshot.sources)
}

pub(crate) fn selected_description(
    source: &CollectionDescription,
) -> Result<CollectionDescriptionFields<SuspectPagesScope>> {
    if source.source != READ.selected.source {
        return Err(invalid());
    }
    source.declared_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::SuspectPages)), |scope| {
        let Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
            native_database,
            database_writable,
        })) = scope
        else {
            return Err(invalid());
        };
        Ok((
            READ.source_id(),
            SuspectPagesScope::Selected {
                native_database: native_database.as_ref().clone(),
                database_writable: *database_writable,
            },
        ))
    })
}

pub fn suspect_page_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    (READ.selected.context)(&selected_description(source)?)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
