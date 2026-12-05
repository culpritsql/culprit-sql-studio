//! Project the owner's retained timing row into the existing captured DTO.
use crate::value::Rec;
use culprit_core::{
    Result,
    telemetry::{MssqlCompilationStage, MssqlCompilationTimings},
};
use culprit_mssql_knowledge::query_store::compilation;

#[cfg(test)]
use compilation::SYNAPSE_STAGE_TIMING_SENTINELS;
pub(super) use compilation::columns;

pub(super) fn decode(row: &Rec) -> Result<MssqlCompilationTimings> {
    let point = compilation::decode(row)?;
    let stage = |stage: compilation::Stage| MssqlCompilationStage {
        average_duration_us: stage.average_duration_us,
        last_duration_us: stage.last_duration_us,
        average_cpu_us: stage.average_cpu_us,
        last_cpu_us: stage.last_cpu_us,
    };
    Ok(MssqlCompilationTimings {
        last_duration_us: point.last_duration_us,
        binding: stage(point.binding),
        optimization: stage(point.optimization),
    })
}

#[cfg(test)]
mod tests;
