//! Database point reads retain the original authority between both UTC observations and final confirmation.
use crate::database_identity::GovernanceProjection;
use crate::session::clock as native_clock;
use crate::session::{FrozenDeclaration, SqlServerSession};
use crate::subject::{DatabaseAuthority, Identity};
use culprit_model::Result;
use culprit_model::time::ObservationWindow;
use culprit_protocol::CollectionStop;

pub struct DatabaseObservation {
    pub owner: Identity,
    pub metadata_visible: bool,
    from: String,
}
impl DatabaseObservation {
    async fn with_owner<R: SqlServerSession>(owner: Identity, reader: &mut R) -> Result<Self> {
        let (from, metadata_visible) = native_clock(reader).await?;
        Ok(Self { owner, from, metadata_visible })
    }
    async fn finish<R: SqlServerSession>(self, reader: &mut R) -> Result<ObservedDatabase> {
        let (until, metadata_visible) = native_clock(reader).await?;
        if !self.owner.accepts_observation_bounds(&self.from, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(ObservedDatabase {
            owner: self.owner,
            metadata_visible,
            window: ObservationWindow {
                observed_from: culprit_model::UtcInstant::parse(&self.from).map_err(|_| crate::row::invalid_data())?,
                observed_until: culprit_model::UtcInstant::parse(&until).map_err(|_| crate::row::invalid_data())?,
            },
        })
    }
}
pub struct ObservedDatabase {
    pub owner: Identity,
    pub window: ObservationWindow,
    pub metadata_visible: bool,
}
impl ObservedDatabase {
    async fn verify<R: SqlServerSession>(&self, reader: &mut R, host: &str, port: u16) -> Result<bool> {
        let after = self.owner.recheck(reader, host, port).await?;
        Ok(self.owner.confirmed_by(&after, &self.window.observed_until))
    }
}

/// A point selects its authority and decodes its observations. Every point uses the same held clock pair.
#[async_trait::async_trait]
pub trait DatabasePoint: Send + Sync {
    type Rows: Send;
    type Frame: Send;
    fn authority(&self) -> DatabaseAuthority;
    fn require_owner(&self, _owner: &Identity) -> Result<()> {
        Ok(())
    }
    async fn read<S: SqlServerSession>(&self, io: &mut S, database: &DatabaseObservation) -> Result<Self::Rows>;
    fn frame(&self, observed: &ObservedDatabase, rows: Self::Rows) -> Result<Self::Frame>;
}

pub struct PointCapture<D> {
    point: D,
    host: String,
    port: u16,
    observed: Option<ObservedDatabase>,
}
impl<D: DatabasePoint> PointCapture<D> {
    pub fn new(point: D, host: String, port: u16) -> Self {
        Self { point, host, port, observed: None }
    }
}
#[async_trait::async_trait]
impl<D: DatabasePoint> FrozenDeclaration for PointCapture<D> {
    type Frame = D::Frame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<Self::Frame> {
        self.observed = None;
        let owner =
            self.point.authority().read(io, &self.host, self.port, GovernanceProjection::Identity).await?.identity;
        self.point.require_owner(&owner)?;
        let started = DatabaseObservation::with_owner(owner, io).await?;
        let rows = self.point.read(io, &started).await?;
        let observed = started.finish(io).await?;
        let frame = self.point.frame(&observed, rows)?;
        self.observed = Some(observed);
        Ok(frame)
    }
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        self.observed.as_ref().ok_or_else(crate::row::invalid_data)?.verify(io, &self.host, self.port).await
    }
}
