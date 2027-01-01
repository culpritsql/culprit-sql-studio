//! A database-local DMV point requires the original database and held process at final verification.
use crate::declared_read::ReadRoute;
use crate::local_point::{LocalPoint, LocalPointFrame, LocalPointSample};
use crate::reads::DeclaredRecipe;
use crate::resources::performance::PROFILE;
use crate::resources::reads::performance::database::DatabasePerformanceCounters;
use crate::row::invalid_data;
use crate::session::{FrozenRequest, Opening, SqlServerSession, source_failure};
use crate::subject::observation::{DatabaseObservation, DatabasePoint, ObservedDatabase, PointCapture};
use crate::subject::{DatabaseAuthority, Identity};
use crate::suspect_pages::{READ, SuspectPageSample, SuspectPages};
use culprit_model::coverage::{SourcePart, WhyPartial};
use culprit_model::{Error, ErrorCode, NativeIdentity, ObservationBounds};
use culprit_model::{Result, StateSourceCoverage};
use culprit_protocol::CollectionStop;
use culprit_protocol::NativeReadContext;
fn require_owner(point: LocalPoint, owner: &Identity) -> Result<&crate::local_source::Context> {
    if let Identity::LocalDatabase(local) = owner {
        let version = local.activity.version()?;
        let available = match point {
            LocalPoint::SuspectPages => READ.available_on(version, ReadRoute::Selected),
            LocalPoint::DatabasePerformanceCounters => version.supports_database_performance_counters(),
        };
        if available {
            return Ok(local);
        }
    }
    Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))
}

async fn suspect_pages<R: SqlServerSession>(
    reader: &mut R,
    owner: &crate::local_source::Context,
) -> Result<SuspectPageSample> {
    let generation = reader.connection_generation();
    owner.require_server()?;
    if !owner.is_qualified()
        || generation.is_none_or(|generation| generation == 0)
        || generation != owner.connection_generation()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let facts = crate::operations::reads::read(reader, crate::operations::reads::Kind::SuspectPages, 1).await?;
    let crate::operations::reads::Facts::SuspectPages(point) = facts else { return Err(invalid_data()) };
    if reader.connection_generation() != generation
        || point.row.native_database_id != owner.database_id
        || point.row.database != owner.activity.database.database
        || point.row.database_writable != owner.activity.writable
        || ObservationBounds::new(&owner.activity.at, point.observed_at.as_str()).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(point)
}

impl FrozenRequest for LocalPoint {
    type Capture = PointCapture<Self>;
    fn capture(self, Opening { subject, host, port, .. }: Opening) -> Result<Self::Capture> {
        Ok(PointCapture::new(self, subject, host, port))
    }
}

impl LocalPoint {
    /// What a login needs for this one source.
    fn rights(self) -> &'static [culprit_model::error::DeclaredRight] {
        match self {
            Self::SuspectPages => SuspectPages::RECIPE.rights.named,
            Self::DatabasePerformanceCounters => DatabasePerformanceCounters::RECIPE.rights.named,
        }
    }
}

#[async_trait::async_trait]
impl DatabasePoint for LocalPoint {
    type Frame = LocalPointFrame;
    type Rows = (NativeIdentity, StateSourceCoverage, Option<LocalPointSample>);
    fn authority(&self) -> DatabaseAuthority {
        match self {
            // A collector asks every database for them by itself.
            Self::SuspectPages => DatabaseAuthority::LocalDatabaseOn(SuspectPages::RECIPE.editions),
            Self::DatabasePerformanceCounters => DatabaseAuthority::LocalDatabase,
        }
    }
    fn require_owner(&self, owner: &Identity) -> Result<()> {
        require_owner(*self, owner).map(|_| ())
    }
    async fn read<S: SqlServerSession>(&self, io: &mut S, started: &DatabaseObservation) -> Result<Self::Rows> {
        let Identity::LocalDatabase(local) = &started.owner else { return Err(invalid_data()) };
        started.owner.admit(io).await?;
        let sample = match *self {
            LocalPoint::SuspectPages => suspect_pages(io, local).await.map(|point| {
                let part = point.row.part();
                (LocalPointSample::SuspectPages(point), part)
            }),
            LocalPoint::DatabasePerformanceCounters => {
                let fields = PROFILE.database_field_ids.len();
                crate::resources::reads::performance::read_current(io, fields, local).await.map(|read| {
                    let part = (read.native_rows != fields).then_some(SourcePart::Because(WhyPartial::LeftOut));
                    (LocalPointSample::DatabasePerformanceCounters(read), part)
                })
            }
        };
        let source = self.source().into();
        let (coverage, sample) = match sample {
            Ok((sample, part)) => (StateSourceCoverage::collected(source, 1).with_part(part), Some(sample)),
            Err(error) => (source_failure(source, error, self.rights())?, None),
        };
        let native_database = local.native_identity()?;
        Ok((native_database, coverage, sample))
    }
    fn frame(
        &self,
        observed: &ObservedDatabase,
        (native_database, coverage, sample): Self::Rows,
    ) -> Result<Self::Frame> {
        let (from, until) = (&observed.window.observed_from, &observed.window.observed_until);
        let context = NativeReadContext {
            observed_from: from.as_str().to_owned(),
            ..observed.owner.read_context(from.as_str(), until.as_str())?
        };
        Ok(LocalPointFrame { context, native_database, coverage, sample })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_history::fixture::authority_replies;
    use crate::resources::reads::{history::fixture::instance_pressure_row, performance::database::fixture::recorded};
    use crate::row::{NativeRow, Val};
    use crate::session::{FrozenDeclaration, scripted::FakeRead};
    use culprit_protocol::CollectionSubject;

    /// The report shows the counters that are there. It must not look as if the missing one was 0 or didn't change.
    #[tokio::test]
    async fn the_counters_of_a_database_say_if_one_is_missing() {
        for (counters, has_all) in [(3, true), (2, false)] {
            let clock = |at: &str| {
                Ok(vec![NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(1))])])
            };
            let mut answers = authority_replies(3, "2020-01-01T06:00:00Z");
            answers.extend([
                clock("2020-01-01T06:00:00Z"),
                Ok(vec![instance_pressure_row()]),
                Ok(recorded().into_iter().take(counters).collect()),
                clock("2020-01-01T06:00:01Z"),
            ]);
            let (point, subject) = (LocalPoint::DatabasePerformanceCounters, CollectionSubject::Database);
            let mut capture = PointCapture::new(point, subject, "fixture.invalid".into(), 1433);
            let frame = capture.observe(&mut FakeRead::new(answers).with_generation(1)).await.unwrap();
            let Some(LocalPointSample::DatabasePerformanceCounters(read)) = &frame.sample else { panic!() };
            assert_eq!((read.sample.counters.len(), frame.coverage.complete_scope), (counters, has_all));
        }
    }
}
