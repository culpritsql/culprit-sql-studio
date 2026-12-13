//! Open and settle the shared processor topology observation.
#[cfg(test)]
use crate::read::ReadError;
use crate::read::ReadSession;
use culprit_model::Coverage;
use culprit_mssql_knowledge::resources::processor::Topology;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
#[cfg(test)]
mod cpu;
#[cfg(test)]
pub(crate) use cpu::native::tests as cpu_test_support;
pub(crate) use culprit_mssql_knowledge::resources::reads::processors::*;

pub(crate) async fn collect(
    pool: std::sync::Arc<crate::conn::Pool>,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> Option<Topology> {
    let mut reader = ReadSession::new(pool, CollectionBudget::default());
    let result = read(&mut reader, crate::instance::supports_profile(probe.engine_edition, probe.major)).await;
    let result = if reader.close().await == SourceShutdown::Unconfirmed {
        Err(CollectionStop::CancellationUnconfirmed.error())
    } else {
        result
    };
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    });
    coverage.read(&crate::sources::PROCESSOR_TOPOLOGY, result)
}

#[cfg(test)]
pub(crate) mod tests;
