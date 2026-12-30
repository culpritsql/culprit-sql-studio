//! Database point reads retain the original authority between both UTC observations and final confirmation.
use crate::database_identity::GovernanceProjection;
use crate::session::clock as native_clock;
use crate::session::{FrozenDeclaration, SqlServerSession};
use crate::subject::{DatabaseAuthority, Identity, read_detail};
use culprit_model::Result;
use culprit_model::time::ObservationWindow;
use culprit_protocol::{CollectionStop, CollectionSubject};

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
        if !self.owner.confirmed_by(&after, self.window.observed_until.as_str()) {
            return Ok(false);
        }
        if let Some(guard) = reader.read_binding() {
            let context = match (&self.owner, &after) {
                (Identity::CatalogDatabase(before), Identity::CatalogDatabase(after)) => before.completed(after)?,
                _ => {
                    self.owner.read_context(self.window.observed_from.as_str(), self.window.observed_until.as_str())?
                }
            };
            guard.verify_server(&context, after.unplaced().as_ref(), reader.connection_generation())?;
        }
        Ok(true)
    }
}

/// A point selects its authority and decodes its observations. Every point uses the same held clock pair.
#[async_trait::async_trait]
pub trait DatabasePoint: Send + Sync {
    type Rows: Send;
    type Frame: Send;
    /// What proves a database. A server and an elastic pool prove themselves in one way only.
    fn authority(&self) -> DatabaseAuthority;
    fn require_owner(&self, _owner: &Identity) -> Result<()> {
        Ok(())
    }
    async fn read<S: SqlServerSession>(&self, io: &mut S, database: &DatabaseObservation) -> Result<Self::Rows>;
    fn frame(&self, observed: &ObservedDatabase, rows: Self::Rows) -> Result<Self::Frame>;
}

pub struct PointCapture<D> {
    point: D,
    subject: CollectionSubject,
    host: String,
    port: u16,
    observed: Option<ObservedDatabase>,
}
impl<D: DatabasePoint> PointCapture<D> {
    pub fn new(point: D, subject: CollectionSubject, host: String, port: u16) -> Self {
        Self { point, subject, host, port, observed: None }
    }
}
#[async_trait::async_trait]
impl<D: DatabasePoint> FrozenDeclaration for PointCapture<D> {
    type Frame = D::Frame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<Self::Frame> {
        self.observed = None;
        if let Some(guard) = io.read_binding() {
            guard.ensure_active()?;
        }
        let (detail, authority) = (GovernanceProjection::Identity, self.point.authority());
        let owner = read_detail(io, &self.subject, &self.host, self.port, detail, authority).await?.identity;
        self.point.require_owner(&owner)?;
        let started = DatabaseObservation::with_owner(owner, io).await?;
        if let Some(guard) = io.read_binding() {
            let context = match &started.owner {
                Identity::CatalogDatabase(owner) => owner.owner()?,
                owner => owner.read_context(&started.from, &started.from)?,
            };
            guard.bind_server(&context, started.owner.unplaced().as_ref(), io.connection_generation())?;
        }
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

/// The approval and any observed local process must stay attached to the original connection.
pub(crate) struct HeldSubject<'a> {
    owner: &'a Identity,
    binding: Option<&'a crate::activity::profile::ActivityBinding>,
    instance_generation: Option<u64>,
}

impl<'a> HeldSubject<'a> {
    pub(crate) fn new(owner: &'a Identity, binding: Option<&'a crate::activity::profile::ActivityBinding>) -> Self {
        Self { owner, binding, instance_generation: None }
    }
    pub(crate) fn with_instance_generation(mut self, generation: Option<u64>) -> Self {
        self.instance_generation = generation;
        self
    }
    pub(crate) fn check(&self, io: &impl SqlServerSession) -> Result<()> {
        let generation = io.connection_generation();
        // The binding remembers what ended the connection, so it answers first.
        if let Some(binding) = self.binding {
            binding.guard().check_connection(generation)?;
        }
        if self.instance_generation.is_some_and(|original| generation != Some(original)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        match self.owner {
            Identity::LocalDatabase(owner) | Identity::DatabaseOnServer(owner) => owner.check_transport(generation)?,
            Identity::PoolServed(pool) => pool.check_transport(io)?,
            _ => {}
        }
        Ok(())
    }
    pub(crate) async fn admit(&self, io: &mut impl SqlServerSession) -> Result<()> {
        self.check(io)?;
        self.owner.admit(io).await?;
        self.check(io)
    }
    pub(crate) async fn clock(&self, io: &mut impl SqlServerSession) -> Result<(String, bool)> {
        self.check(io)?;
        let result = native_clock(io).await;
        self.confirm_after(io, &result)?;
        result
    }
    /// Preserve the original native failure if authority also changed during the read.
    pub(crate) fn confirm_after<T>(&self, io: &impl SqlServerSession, result: &Result<T>) -> Result<()> {
        if let Err(changed) = self.check(io) {
            return Err(result.as_ref().err().cloned().unwrap_or(changed));
        }
        Ok(())
    }
}
