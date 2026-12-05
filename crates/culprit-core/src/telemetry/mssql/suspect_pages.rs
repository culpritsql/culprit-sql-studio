//! Editable native page history is a retained snapshot, never a current integrity assessment or event feed.
use super::*;
use crate::SourceState;
use crate::facts::mssql::read_contract;
use crate::telemetry::MssqlDataset;
use culprit_model::UtcInstant;
use culprit_mssql::suspect_pages::{READ, SuspectPageRow, SuspectPagesRead, SuspectPagesScope, validate_read};
use culprit_protocol::{CapturedReadFields, CollectionDescriptionFields, ObservationFrame, Sample};

pub const SUSPECT_PAGES_CAPTURE: &str = "suspect-page-history-state";

/// The native aggregate and its acquisition clock, as used by both scan and selected capture.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct SuspectPagePoint {
    pub row: SuspectPageRow,
    pub observed_at: UtcInstant,
}

impl SuspectPagePoint {
    pub fn is_valid(&self) -> bool {
        self.row.is_valid()
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(invalid());
        }
        serde_json::to_vec(&(&self.row.database, self.row.native_database_id.to_string(), &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| invalid())
    }

    pub fn sample(&self) -> Result<Sample<SuspectPageRow>> {
        Ok(Sample {
            source: READ.source_id(),
            key: self.key()?,
            observed_at: self.observed_at.clone(),
            row: self.row.clone(),
        })
    }

    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        selected_description(source)
            .and_then(|description| finish_read(description, vec![self.sample()?], true))
            .is_ok()
    }
}

/// A selected read's custody envelope supplies the frame and scope, and its original rows supply the samples.
pub fn retained_suspect_pages(
    source: &CollectionDescription,
    rows: &[&crate::Observation],
    read_complete: bool,
) -> Result<SuspectPagesRead> {
    let description = selected_description(source)?;
    let rows = match rows {
        [] => Vec::new(),
        [row] if row.is_valid() && row.source == READ.source.name => {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::SuspectPagesSample(point),
            )) = &row.body
            else {
                return Err(invalid());
            };
            vec![Sample {
                source: culprit_model::SourceId::parse(row.source.as_str())?,
                key: row.key.clone(),
                observed_at: point.observed_at.clone(),
                row: point.row.clone(),
            }]
        }
        _ => return Err(invalid()),
    };
    finish_read(description, rows, read_complete)
}

pub(crate) fn retained_suspect_pages_from_captured(read: &CapturedOperationalRead) -> Result<SuspectPagesRead> {
    if !read.is_valid() {
        return Err(invalid());
    }
    let rows = read.observations.iter().collect::<Vec<_>>();
    retained_suspect_pages(&read.description, &rows, read.read_complete)
}

fn finish_read(
    description: CollectionDescriptionFields<SuspectPagesScope>,
    rows: Vec<Sample<SuspectPageRow>>,
    read_complete: bool,
) -> Result<SuspectPagesRead> {
    let read = CapturedReadFields { description, rows, read_complete };
    validate_read(&read)?;
    Ok(read)
}

/// The current selected native ID and process are acquisition provenance, not the history row's incarnation.
pub fn suspect_pages_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
        && snapshot.records <= culprit_mssql::suspect_pages::MAX_ROWS
        && matches!(snapshot.sources.as_slice(), [source] if source.source == READ.source.name && source.records == snapshot.records && source.state != SourceState::Empty)
}

fn selected_description(source: &CollectionDescription) -> Result<CollectionDescriptionFields<SuspectPagesScope>> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::SuspectPagesScope {
                native_database,
                database_writable,
            })),
    } = &source.observation
    else {
        return Err(invalid());
    };
    if source.source != SUSPECT_PAGES_CAPTURE || snapshot.dataset != SnapshotDataset::Mssql(MssqlDataset::SuspectPages)
    {
        return Err(invalid());
    }
    Ok(CollectionDescriptionFields {
        target: read_contract::target(&source.target)?,
        partition: read_contract::partition(&source.partition),
        source: READ.source_id(),
        continuity: source.continuity.clone(),
        observation: ObservationFrame::Snapshot {
            observed_from: UtcInstant::parse(&snapshot.observed_from)?,
            observed_until: UtcInstant::parse(&snapshot.observed_until)?,
            records: snapshot.records,
            sources: snapshot.sources.iter().map(read_contract::coverage).collect(),
        },
        scope: SuspectPagesScope::Selected {
            native_database: read_contract::native_identity(native_database),
            database_writable: *database_writable,
        },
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

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
