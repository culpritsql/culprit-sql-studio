//! Bind paired captured CPU originals to the owner's pure interval interpreter.

use culprit_mssql::resources::processor::MSSQL_CPU_POOLS_SOURCE;

use crate::telemetry::*;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::instance::report::{
    ProcessCpuIntervalReport,
    process_cpu::interval::{CpuPoolOriginal, explain as explain_interval},
};

pub(crate) fn explain(
    first: &CapturedOperationalRead,
    second: &CapturedOperationalRead,
) -> Result<ProcessCpuIntervalReport> {
    if !first.is_valid()
        || !second.is_valid()
        || !cpu_profile_header_is_valid(&first.description)
        || !cpu_profile_header_is_valid(&second.description)
    {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let a = unpack(first)?;
    let b = unpack(second)?;
    explain_interval(&a, &b)
}

fn unpack(read: &CapturedOperationalRead) -> Result<CpuPoolOriginal<'_>> {
    let context = read.context()?;
    let coverage = read.source_coverage(MSSQL_CPU_POOLS_SOURCE);
    let mut pool_samples = Some(Vec::new());
    for row in read.observations.iter().filter(|row| row.source == MSSQL_CPU_POOLS_SOURCE) {
        match &row.body {
            crate::ObservationBody::CounterSet(sample) => {
                if let Some(samples) = &mut pool_samples {
                    samples.push(sample.as_ref());
                }
            }
            _ => {
                pool_samples = None;
                break;
            }
        }
    }
    Ok(CpuPoolOriginal {
        capture: &read.origin.capture,
        context,
        coverage,
        read_complete: read.read_complete,
        pool_samples,
    })
}
