//! Database point reads retain the original authority between both UTC observations and final confirmation.
use super::{
    native_clock,
    subject::{DatabaseAuthority, Identity},
};
use crate::read::NativeRead;
use culprit_model::{Result, time::ObservationWindow};
use culprit_mssql_knowledge::database_identity::GovernanceProjection;
use culprit_protocol::CollectionStop;

pub(super) struct DatabaseObservation {
    pub owner: Identity,
    pub metadata_visible: bool,
    from: String,
}
impl DatabaseObservation {
    pub async fn start<R: NativeRead>(
        authority: DatabaseAuthority,
        reader: &mut R,
        host: &str,
        port: u16,
    ) -> Result<Self> {
        let owner = authority.read(reader, host, port, GovernanceProjection::Identity).await?.identity;
        Self::with_owner(owner, reader).await
    }
    pub async fn with_owner<R: NativeRead>(owner: Identity, reader: &mut R) -> Result<Self> {
        let (from, metadata_visible) = native_clock::clock(reader).await?;
        Ok(Self { owner, from, metadata_visible })
    }
    pub async fn finish<R: NativeRead>(self, reader: &mut R) -> Result<ObservedDatabase> {
        let (until, metadata_visible) = native_clock::clock(reader).await?;
        if !self.owner.accepts_observation_bounds(&self.from, &until) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(ObservedDatabase {
            owner: self.owner,
            metadata_visible,
            window: ObservationWindow {
                observed_from: culprit_model::UtcInstant::parse(&self.from).map_err(|_| crate::read::invalid_data())?,
                observed_until: culprit_model::UtcInstant::parse(&until).map_err(|_| crate::read::invalid_data())?,
            },
        })
    }
}
pub(super) struct ObservedDatabase {
    pub owner: Identity,
    pub window: ObservationWindow,
    pub metadata_visible: bool,
}
impl ObservedDatabase {
    pub async fn verify<R: NativeRead>(&self, reader: &mut R, host: &str, port: u16) -> Result<bool> {
        let after = self.owner.recheck(reader, host, port).await?;
        Ok(self.owner.confirmed_by(&after, &self.window.observed_until))
    }
}
