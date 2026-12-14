//! Optional Azure resource samples contribute both resource history and pressure coverage.
use crate::session::{ReadError, SqlServerSession};
use crate::{
    resources::{
        reads::history::{Sample, Summary, retained},
        scan_pressure::signals::resource_signals,
    },
    sources,
};
use culprit_model::{Capability, Coverage, Result};

#[derive(Default)]
pub struct ResourcePart {
    pub samples: Vec<Sample>,
    pub signals: Vec<culprit_model::resources::Signal>,
    pub outcome: Coverage,
}
pub fn resource_part(result: Result<Vec<Sample>>, include_pressure: bool, grant: &str) -> ResourcePart {
    let mut part = ResourcePart::default();
    let result = result.map_err(|error| crate::sources::permission_hint(error, || grant));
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

pub async fn snapshot_from<R: SqlServerSession>(io: &mut R) -> Result<Vec<Sample>> {
    let result = retained(io).await.map_err(ReadError::into_error);
    crate::session::finish(io, result).await
}
