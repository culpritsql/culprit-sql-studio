//! Bind tempdb metadata-memory observations to the owner's pure interpreter.

use crate::telemetry::*;
use culprit_model::{Result, locate_error};
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
};
use culprit_mssql::resources::tempdb_metadata_memory::report as owner;
use culprit_mssql::resources::tempdb_metadata_memory::report::TempdbMetadataMemoryReport;
use culprit_protocol::NativeReadContext;

pub struct TempdbMetadataMemoryEvidence<'a> {
    pub context: &'a NativeReadContext,
    pub coverage: &'a StateSourceCoverage,
    pub observations: &'a [&'a crate::Observation],
    pub read_complete: bool,
}

/// A validated original body supplies both native scope and coverage; a current scan contributes no authority.
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<TempdbMetadataMemoryReport> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let context = read.context()?;
    let coverage = read
        .source_coverage(crate::source_id::TEMPDB_METADATA_MEMORY)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let observations = read.observations.iter().filter(|row| row.source == coverage.source).collect::<Vec<_>>();
    explain(TempdbMetadataMemoryEvidence {
        context: &context,
        coverage,
        observations: &observations,
        read_complete: read.read_complete,
    })
}

pub fn explain(input: TempdbMetadataMemoryEvidence<'_>) -> Result<TempdbMetadataMemoryReport> {
    owner::validate_header(input.context, input.coverage, input.observations.len(), input.read_complete)?;
    let invalid = || CollectionStop::InvalidPage.error();
    let mut samples = Vec::with_capacity(input.observations.len());
    for row in input.observations {
        if !row.is_valid() || row.source != input.coverage.source {
            return Err(locate_error!(invalid()));
        }
        let crate::ObservationBody::CounterSet(sample) = &row.body else {
            return Err(locate_error!(invalid()));
        };
        samples.push((row.key.as_str(), sample.as_ref()));
    }
    owner::explain_samples(input.context, input.coverage, &samples, input.read_complete)
}

#[cfg(test)]
mod tests;
