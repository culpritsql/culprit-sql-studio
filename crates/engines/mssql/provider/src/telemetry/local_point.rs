//! A database-local DMV point requires the original database and held process at final verification.
use super::{
    database_observation::{DatabaseObservation, ObservedDatabase},
    subject::{DatabaseAuthority, Identity},
};
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data, source_failure},
};
use culprit_model::{Error, ErrorCode, ObservationBounds, Result, StateSourceCoverage};
use culprit_mssql_knowledge::{
    SqlServerVersion,
    database_identity::GovernanceProjection,
    declared_read::ReadRoute,
    local_point::{LocalPoint, LocalPointFrame, LocalPointSample},
    resources::performance::PROFILE,
    suspect_pages::{READ, SuspectPageSample},
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeReadContext, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub type LocalPointCapture = Box<dyn NativeFrozenCapture<Frame = LocalPointFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    point: LocalPoint,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<LocalPointCapture> {
    let reader = ReadSession::collection(pool, point.budget(budget))?;
    Ok(from_reader(reader, point, host, port))
}
pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: LocalPoint,
    host: String,
    port: u16,
) -> LocalPointCapture {
    Box::new(LocalPointReader { io, point, host, port, observed: None })
}
struct LocalPointReader<R> {
    io: R,
    point: LocalPoint,
    host: String,
    port: u16,
    observed: Option<ObservedDatabase>,
}

fn require_owner(point: LocalPoint, owner: &Identity) -> Result<&crate::local_source::Context> {
    if let Identity::LocalDatabase(local) = owner {
        let version = SqlServerVersion {
            edition: u32::try_from(local.activity.edition).unwrap_or_default(),
            major: local.activity.major,
        };
        let available = match point {
            LocalPoint::SuspectPages => READ.available_on(version, ReadRoute::Selected),
            LocalPoint::DatabasePerformanceCounters => matches!(version.edition, 2..=4) && version.major >= 16,
        };
        if available {
            return Ok(local);
        }
    }
    Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
}

async fn suspect_pages<R: NativeRead>(
    reader: &mut R,
    owner: &crate::local_source::Context,
) -> Result<SuspectPageSample> {
    let generation = reader.connection_generation();
    if !owner.is_qualified()
        || owner.activity.writable != Some(true)
        || generation.is_none_or(|generation| generation == 0)
        || generation != owner.connection_generation()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let facts = crate::operations::native::read(reader, crate::operations::native::Kind::SuspectPages, 1).await?;
    let crate::operations::native::Facts::SuspectPages(point) = facts else { return Err(invalid_data()) };
    if reader.connection_generation() != generation
        || point.row.native_database_id != owner.database_id
        || point.row.database != owner.activity.database.database
        || point.row.database_writable != owner.activity.writable
        || point.row.database_writable != Some(true)
        || ObservationBounds::new(&owner.activity.at, point.observed_at.as_str()).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(point)
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for LocalPointReader<R> {
    type Frame = LocalPointFrame;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<LocalPointFrame> {
        let owner = DatabaseAuthority::LocalDatabase
            .read(&mut self.io, &self.host, self.port, GovernanceProjection::Identity)
            .await?
            .identity;
        require_owner(self.point, &owner)?;
        let started = DatabaseObservation::with_owner(owner, &mut self.io).await?;
        let Identity::LocalDatabase(local) = &started.owner else { return Err(invalid_data()) };
        started.owner.admit(&mut self.io).await?;
        let sample = match self.point {
            LocalPoint::SuspectPages => {
                suspect_pages(&mut self.io, local).await.map(|row| (LocalPointSample::SuspectPages(row), true))
            }
            LocalPoint::DatabasePerformanceCounters => {
                let fields = PROFILE.database_field_ids.len();
                crate::performance::read_current(&mut self.io, fields, local).await.map(|read| {
                    let complete = read.native_rows == fields;
                    (LocalPointSample::DatabasePerformanceCounters(read), complete)
                })
            }
        };
        let source = self.point.source().into();
        let (coverage, sample) = match sample {
            Ok((sample, complete)) => (StateSourceCoverage::observed(source, 1, complete), Some(sample)),
            Err(error) => (source_failure(source, error)?, None),
        };
        let native_database = local.native_identity()?;
        let observed = started.finish(&mut self.io).await?;
        let context = NativeReadContext {
            target: observed.owner.target(),
            partition: observed.owner.partition()?,
            observed_from: observed.window.observed_from.clone(),
            observed_until: observed.window.observed_until.clone(),
            database_writable: Some(true),
        };
        self.observed = Some(observed);
        Ok(LocalPointFrame { context, native_database, coverage, sample })
    }
    async fn verify(&mut self) -> Result<bool> {
        self.observed.as_ref().ok_or_else(invalid_data)?.verify(&mut self.io, &self.host, self.port).await
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
pub(super) mod fixtures {
    use super::*;
    use crate::resources::test_support::{FakeRead, traced::ReadTrace};
    use culprit_core::{
        facts::mssql::{bind_local_point, bind_reader_work},
        read_adapter::{BoundFrozenReader, FrozenSource},
        telemetry::CollectionRequest,
    };

    pub(in crate::telemetry) type Bound = FrozenSource<BoundFrozenReader<LocalPointFrame, SourceReadMetrics>>;
    pub(in crate::telemetry) fn capture(
        io: FakeRead,
        point: LocalPoint,
        request: &CollectionRequest,
    ) -> (Bound, Arc<ReadTrace>) {
        let (io, trace) = io.with_query_limit(point.budget(&request.budget).max_queries).traced();
        let reader = from_reader(io, point, "fixture.invalid".into(), 1433);
        (bind_local_point(reader, point, request, bind_reader_work).unwrap(), trace)
    }
}
