//! Bind whole-entry plan-cache memory observations to the owner's pure interpreter.
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
use culprit_mssql::plan_cache::memory::report::{self as owner, CacheEntryMemoryInput, CacheEntryMemoryRow};
use culprit_mssql_portable::reports::cache_memory::CacheEntryMemoryReport;
use culprit_protocol::NativeReadContext;

pub struct CacheEntryMemoryEvidence<'a> {
    pub context: &'a NativeReadContext,
    pub observations: &'a [&'a crate::Observation],
    pub source: Option<&'a SourceOutcome>,
    /// Archive completeness is independent of the native source's intentionally selected population.
    pub read_complete: bool,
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

pub fn compare(
    previous: CacheEntryMemoryEvidence<'_>,
    current: CacheEntryMemoryEvidence<'_>,
) -> Result<CacheEntryMemoryReport> {
    owner::validate_header(previous.context, previous.observations.len())?;
    let before = unpack(previous.observations)?;
    owner::validate_header(current.context, current.observations.len())?;
    let after = unpack(current.observations)?;
    owner::compare(
        CacheEntryMemoryInput {
            context: previous.context,
            rows: &before,
            source: previous.source,
            read_complete: previous.read_complete,
        },
        CacheEntryMemoryInput {
            context: current.context,
            rows: &after,
            source: current.source,
            read_complete: current.read_complete,
        },
    )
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
