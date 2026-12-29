//! The complete analytical contract. Recovery-only diagnostic checkpoints have no analytical table.
use super::envelope::COMMON;
use super::prepared;
use super::schema;
use super::schema::LogicalSchema;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::TelemetryStream;
use std::sync::LazyLock;

/// The contract is a part of the program. Its fingerprints take longer than the rest of what a store does when it opens.
static CONTRACT: LazyLock<Result<LogicalCatalog>> = LazyLock::new(LogicalCatalog::assemble);

/// Logical schemas and publication contracts shared by physical stores.
#[derive(Clone)]
pub struct LogicalCatalog {
    schemas: Vec<(TelemetryStream, LogicalSchema)>,
    digest: String,
    publication: LogicalSchema,
}
impl LogicalCatalog {
    pub fn new() -> Result<Self> {
        CONTRACT.clone()
    }
    fn assemble() -> Result<Self> {
        use TelemetryStream::*;
        let mut schemas = Vec::new();
        for stream in TelemetryStream::ALL {
            let schema = match stream {
                QueryRuntime => schema::queries::runtime(&COMMON)?,
                QueryWaits => schema::queries::waits(&COMMON)?,
                QueryDefinitions => schema::definitions::queries(&COMMON)?,
                PlanDefinitions => schema::definitions::plans(&COMMON)?,
                ResourceSamples => schema::samples::resources(&COMMON)?,
                ActivityObservations => schema::activity::observations(&COMMON)?,
                DeadlockEvents => schema::facts::deadlocks(&COMMON)?,
                OperationalSamples => schema::facts::operational(&COMMON)?,
                WaitCounterSamples => schema::samples::wait_counters(&COMMON)?,
                ReplicationSamples => schema::facts::replication(&COMMON)?,
                SettingObservations => schema::samples::settings(&COMMON)?,
                TuningObservations => schema::facts::tuning(&COMMON)?,
                ObjectDefinitions => schema::facts::objects(&COMMON)?,
                DerivedIncidents => schema::derived::incidents(&COMMON)?,
                DerivedFindings => schema::derived::findings(&COMMON)?,
                DerivedChanges => schema::derived::changes(&COMMON)?,
                CollectorConnections => schema::control::connections(&COMMON)?,
                DiagnosticCheckpoints => continue,
            };
            schemas.push((stream, schema));
        }
        let identities = schemas.iter().map(|(stream, schema)| (stream, schema.digest())).collect::<Vec<_>>();
        let publication = schema::control::published_ranges()?;
        let bytes = serde_json::to_vec(&(prepared::PREPARATION_VERSION, identities, publication.digest()))
            .map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        Ok(Self { schemas, digest: digest(&bytes), publication })
    }
    pub fn into_parts(self) -> (Vec<(TelemetryStream, LogicalSchema)>, LogicalSchema) {
        (self.schemas, self.publication)
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn publication(&self) -> &LogicalSchema {
        &self.publication
    }
    pub fn schemas(&self) -> impl Iterator<Item = (TelemetryStream, &LogicalSchema)> {
        self.schemas.iter().map(|(stream, schema)| (*stream, schema))
    }
    pub fn get(&self, stream: TelemetryStream) -> Result<&LogicalSchema> {
        self.schemas
            .iter()
            .find(|(known, _)| *known == stream)
            .map(|(_, schema)| schema)
            .ok_or_else(|| locate_error!(DeliveryProblem::UnsupportedSchema.error(), "evidence.logical_catalog.stream"))
    }
}

/// A physical schema factory is the only destination choice. Stream coverage and contract fingerprinting are shared.
pub struct PhysicalCatalog<S> {
    schemas: Vec<(TelemetryStream, S)>,
    publication: S,
    digest: String,
}
impl<S: super::RowProjection> PhysicalCatalog<S> {
    pub fn new() -> Result<Self> {
        let (logical, publication) = LogicalCatalog::new()?.into_parts();
        let schemas = logical
            .into_iter()
            .map(|(stream, schema)| Ok((stream, S::from_logical(schema)?)))
            .collect::<Result<Vec<_>>>()?;
        let publication = S::from_logical(publication)?;
        let identities = schemas.iter().map(|(stream, schema)| (stream, schema.digest())).collect::<Vec<_>>();
        let bytes = serde_json::to_vec(&(identities, publication.digest()))
            .map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        Ok(Self { schemas, publication, digest: digest(&bytes) })
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn schemas(&self) -> impl Iterator<Item = (TelemetryStream, &S)> {
        self.schemas.iter().map(|(stream, schema)| (*stream, schema))
    }
    pub fn publication(&self) -> &S {
        &self.publication
    }
    /// Every table that Culprit writes, the publication table last.
    pub fn tables(&self) -> impl Iterator<Item = &S> {
        self.schemas.iter().map(|(_, schema)| schema).chain(std::iter::once(&self.publication))
    }
    pub fn get(&self, stream: TelemetryStream) -> Result<&S> {
        self.schemas.iter().find(|(known, _)| *known == stream).map(|(_, schema)| schema).ok_or_else(|| {
            locate_error!(DeliveryProblem::UnsupportedSchema.error(), "evidence.physical_catalog.stream")
        })
    }
}
impl<S: super::RowProjection> super::ProjectionCatalog for PhysicalCatalog<S> {
    fn digest(&self) -> &str {
        self.digest()
    }
    fn schema(&self, stream: TelemetryStream) -> Result<&dyn super::RowProjection> {
        Ok(self.get(stream)?)
    }
    fn streams(&self) -> Vec<(TelemetryStream, &dyn super::RowProjection)> {
        self.schemas().map(|(stream, schema)| (stream, schema as &dyn super::RowProjection)).collect()
    }
    fn publication(&self) -> &dyn super::RowProjection {
        self.publication()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_contract_has_the_same_fingerprint_each_time_it_is_assembled() {
        let assembled = LogicalCatalog::assemble().unwrap();
        assert_eq!(assembled.digest(), LogicalCatalog::assemble().unwrap().digest());
        assert_eq!(assembled.digest(), LogicalCatalog::new().unwrap().digest());
    }
}
