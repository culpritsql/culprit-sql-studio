//! Bind whole-entry plan-cache memory observations to the owner's pure interpreter.
use crate::telemetry::{CollectionDescription, SourceObservation};
use culprit_model::coverage::SourceOutcome;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Result, locate_error};
use culprit_mssql::plan_cache::memory::report::{self as owner, CacheEntryMemoryRow, CacheEntryPopulation};
use culprit_mssql_portable::reports::cache_memory::CacheEntryMemoryReport;
use culprit_protocol::NativeReadContext;

pub fn captured<'a>(
    source: &CollectionDescription,
    observations: &[&'a crate::Observation],
    outcome: SourceOutcome,
    read_complete: bool,
) -> Result<CacheEntryPopulation<'a>> {
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CacheEntryMemoryScope { focus })),
        ..
    } = &source.observation
    else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    let context = source.snapshot_read_context()?;
    owner::validate_header(&context, observations.len())?;
    let rows = unpack(observations)?;
    CacheEntryPopulation::captured(context, focus, &rows, outcome, read_complete)
}

pub fn explain(
    context: &NativeReadContext,
    observations: &[&crate::Observation],
    source: Option<&SourceOutcome>,
) -> Result<CacheEntryMemoryReport> {
    owner::validate_header(context, observations.len())?;
    let rows = unpack(observations)?;
    owner::explain(context, &rows, source)
}

fn unpack<'a>(observations: &[&'a crate::Observation]) -> Result<Vec<CacheEntryMemoryRow<'a>>> {
    observations
        .iter()
        .map(|observation| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCacheEntryMemory(entry),
            )) = &observation.body
            else {
                return Err(locate_error!(owner::invalid()));
            };
            if !observation.is_valid() {
                return Err(locate_error!(owner::invalid()));
            }
            Ok(CacheEntryMemoryRow { source: &observation.source, key: &observation.key, entry: entry.as_ref() })
        })
        .collect()
}

#[cfg(test)]
mod tests;
