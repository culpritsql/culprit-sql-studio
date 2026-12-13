//! Build the native compact baseline from the host snapshot or authenticated originals.
use super::NativeReadContext;
use culprit_model::error::Result;
use culprit_mssql::query_store::compilation::baseline::{
    CompilationBaseline, CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS,
};
use culprit_protocol::CollectionStop;

pub fn compilation_counter_point(row: &crate::Observation) -> Result<CompilationCounterPoint> {
    if !row.is_valid() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlQueryCompilation(native),
    )) = &row.body
    else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    Ok(CompilationCounterPoint::from_compilation(&row.key, native))
}

pub fn compilation_baseline_from_observations(
    source: &str,
    context: Option<NativeReadContext>,
    source_state: Option<culprit_model::coverage::SourceState>,
    observations: &[&crate::Observation],
    reference: Option<culprit_model::identity::ScanReference>,
) -> Result<CompilationBaseline> {
    if observations.len() > MAX_QUERY_COMPILATION_OBSERVATIONS || observations.iter().any(|row| row.source != source) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    CompilationBaseline::from_points(
        source,
        context,
        source_state,
        observations.iter().map(|row| compilation_counter_point(row)),
        reference,
    )
}

pub fn compilation_baseline_from_snapshot(snapshot: &crate::SnapshotDraft) -> Option<CompilationBaseline> {
    let captured = crate::facts::mssql::query_compilation(snapshot)
        .filter(|value| value.is_valid() && value.fits_database(&snapshot.database_identity()))?;
    let source = snapshot.sources.iter().find(|source| *source.source == *captured.source);
    let rows: Vec<_> = captured.observations.iter().collect();
    compilation_baseline_from_observations(
        &captured.source,
        captured.context.clone(),
        source.map(|source| source.state),
        &rows,
        Some(culprit_model::identity::ScanReference::from(snapshot)),
    )
    .ok()
}

#[cfg(test)]
mod tests;
