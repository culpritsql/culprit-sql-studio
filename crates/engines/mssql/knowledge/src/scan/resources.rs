//! Optional Azure resource samples contribute both resource history and pressure coverage.
use super::ScanSessions;
use crate::{
    probe::Probe,
    resources::reads::history::{MAX_RETAINED_SAMPLES, retained},
    session::{ReadError, SqlServerSession},
};
use crate::{
    resources::{
        reads::history::{Sample, Summary},
        scan_pressure::signals::resource_signals,
    },
    sources,
};
use culprit_model::{Capability, Coverage, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

#[derive(Default)]
pub struct ResourcePart {
    pub samples: Vec<Sample>,
    pub signals: Vec<culprit_model::resources::Signal>,
    pub outcome: Coverage,
}
pub fn resource_part(result: Result<Vec<Sample>>, include_pressure: bool, grant: &str) -> ResourcePart {
    let mut part = ResourcePart::default();
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied { error.with_hint(grant.to_owned()) } else { error }
    });
    if include_pressure {
        part.outcome.read(&sources::RESOURCE_USE, result.as_ref().map(|_| ()).map_err(Clone::clone));
    }
    if let Some(samples) = part.outcome.read(&sources::RESOURCES, result) {
        part.outcome.completed(&sources::RESOURCES, samples.len());
        part.outcome.delivered(Capability::ResourceUsage);
        if include_pressure {
            part.signals = resource_signals(&Summary::from_samples(&samples));
        }
        part.samples = samples;
    }
    part
}

const SNAPSHOT_RESOURCE_TIMEOUT_MS: u32 = 10_000;

/// The snapshot owns this read until confirmed completion; successful connections return to the statistics pool.
pub(super) async fn collect(sessions: &impl ScanSessions, probe: &Probe) -> Result<ResourcePart> {
    if !probe.is_azure_sql_database() {
        return Ok(ResourcePart::default());
    }
    let budget = CollectionBudget {
        max_queries: 1,
        max_snapshot_rows: MAX_RETAINED_SAMPLES,
        total_timeout_ms: SNAPSHOT_RESOURCE_TIMEOUT_MS,
        ..CollectionBudget::default()
    };
    let mut io = sessions.open(budget);
    let result = snapshot_from(&mut io).await;
    if result.as_ref().is_err_and(|error| CollectionStop::from_error(error) == CollectionStop::CancellationUnconfirmed)
    {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    Ok(resource_part(result, probe.can_read_dmvs(), &probe.grant_hint()))
}
pub async fn snapshot_from<R: SqlServerSession>(io: &mut R) -> Result<Vec<Sample>> {
    let result = retained(io).await.map_err(ReadError::into_error);
    if io.close().await == SourceShutdown::Unconfirmed {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    result
}
