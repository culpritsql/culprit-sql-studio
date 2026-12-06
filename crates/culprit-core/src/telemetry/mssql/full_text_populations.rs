use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::Error;
use crate::telemetry::MssqlDataset;
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use culprit_model::{ObservationBounds, SourceContinuity};
pub use culprit_mssql::operations::full_text_populations::{
    MAX_FULL_TEXT_POPULATIONS, MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MssqlFullTextPopulation,
    MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget,
};
use culprit_protocol::CollectionStop;
pub fn full_text_population_header_is_valid(
    snapshot: &StateSnapshotDescription,
    metadata: &MssqlFullTextPopulationMetadata,
) -> bool {
    snapshot.is_valid()
        && metadata.is_valid()
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::FullTextPopulations)
        && ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
            .is_some_and(|bounds| bounds.contains(&metadata.observed_at))
        && snapshot.records <= MAX_FULL_TEXT_POPULATIONS
        && matches!(snapshot.sources.as_slice(), [coverage] if coverage.source == MSSQL_FULL_TEXT_POPULATIONS_SOURCE)
}
pub fn full_text_population_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FullTextPopulationsScope {
                target,
                metadata,
                database_writable,
            })),
    } = &source.observation
    else {
        return Err(crate::locate_error!(invalid()));
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: Some(*database_writable),
    };
    if source.source != MSSQL_FULL_TEXT_POPULATIONS_SOURCE
        || source.continuity != SourceContinuity::Unverified
        || !full_text_population_header_is_valid(snapshot, metadata)
        || !MssqlFullTextPopulation::qualifies_capture(&context, target, metadata)
    {
        return Err(crate::locate_error!(invalid()));
    }
    Ok(context)
}

pub fn full_text_point_fits_source(point: &MssqlFullTextPopulation, source: &CollectionDescription) -> bool {
    let Ok(context) = full_text_population_context(source) else { return false };
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FullTextPopulationsScope {
                target,
                metadata,
                ..
            })),
        ..
    } = &source.observation
    else {
        return false;
    };
    point.fits_original(&context, target, metadata)
}
fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
mod tests;
