//! Editable native page history is a retained snapshot, never a current integrity assessment or event feed.
use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::telemetry::{CapturedOperationalRead, StateSnapshotDescription};
use crate::{Observation, ObservationBody, observation::DeclaredSample};
use culprit_model::coverage::SourceState;
use culprit_mssql::suspect_pages::{READ, SuspectPageSample, SuspectPagesRead, SuspectPagesScope, validate_read};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionStop;
use culprit_protocol::{CapturedReadFields, CollectionDescriptionFields, ObservationFrame};

pub use culprit_mssql::suspect_pages::CAPTURE_SOURCE as SUSPECT_PAGES_CAPTURE;

pub fn suspect_page_observation(sample: SuspectPageSample) -> Observation {
    Observation::declared_sample(DeclaredSample::SuspectPages(Box::new(sample)))
}

pub fn suspect_page_sample(observation: &Observation) -> Result<&SuspectPageSample> {
    match &observation.body {
        ObservationBody::DeclaredSample(DeclaredSample::SuspectPages(sample)) if observation.is_valid() => Ok(sample),
        _ => Err(invalid()),
    }
}

impl Observation {
    pub(crate) fn validate_declared_sample_source(&self, source: &CollectionDescription) -> Option<Result<()>> {
        match &self.body {
            ObservationBody::DeclaredSample(DeclaredSample::SuspectPages(_)) => {
                Some(retained_suspect_pages(source, &[self], true).map(drop))
            }
            _ => None,
        }
    }
}

/// A selected read's custody envelope supplies the frame and scope, and its original rows supply the samples.
pub fn retained_suspect_pages(
    source: &CollectionDescription,
    rows: &[&Observation],
    read_complete: bool,
) -> Result<SuspectPagesRead> {
    let description = selected_description(source)?;
    let rows = match rows {
        [] => Vec::new(),
        [row] => vec![suspect_page_sample(row)?.clone()],
        _ => return Err(invalid()),
    };
    let read = CapturedReadFields { description, rows, read_complete };
    validate_read(&read)?;
    Ok(read)
}

pub(crate) fn retained_suspect_pages_from_captured(read: &CapturedOperationalRead) -> Result<SuspectPagesRead> {
    if !read.is_valid() {
        return Err(invalid());
    }
    let rows = read.observations.iter().collect::<Vec<_>>();
    retained_suspect_pages(&read.description, &rows, read.read_complete)
}

/// The current selected native ID and process are acquisition provenance, not the history row's incarnation.
pub fn suspect_pages_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
        && snapshot.records <= culprit_mssql::suspect_pages::MAX_ROWS
        && matches!(snapshot.sources.as_slice(), [source] if source.source == READ.source.name && source.records == snapshot.records && source.state != SourceState::Empty)
}

fn selected_description(source: &CollectionDescription) -> Result<CollectionDescriptionFields<SuspectPagesScope>> {
    if source.source != SUSPECT_PAGES_CAPTURE {
        return Err(invalid());
    }
    source.declared_snapshot(SnapshotDataset::Mssql(MssqlDataset::SuspectPages), |scope| {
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
    let description = selected_description(source)?;
    (READ.admit)(&description)?;
    let ObservationFrame::Snapshot { observed_from, observed_until, .. } = description.observation else {
        return Err(invalid());
    };
    Ok(NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: observed_from.into(),
        observed_until: observed_until.into(),
        database_writable: Some(true),
    })
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
