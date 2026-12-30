//! Original current-pool points reuse the native membership projection, never catalog/DMV ID joins.
use super::*;
use crate::resources::pool::{MssqlPoolCurrentPoint, current_pool_identity_query, partition_of};
use crate::row::{integer, optional_boolean};
use culprit_model::time::ObservationBounds;
use culprit_protocol::SourcePartition;

#[derive(Clone)]
pub struct CurrentContext {
    pub point: MssqlPoolCurrentPoint,
    /// Of a readable copy. The primary's counters belong to the pool.
    pub process: Option<String>,
    generation: u64,
}
impl CurrentContext {
    pub async fn read(reader: &mut impl SqlServerSession) -> Result<Self> {
        let mut context = Self::read_native(reader).await?;
        if !context.point.database_writable {
            context.process = Some(crate::local_source::process::start_of_copy(reader).await?);
            context.check_transport(reader)?;
        }
        Ok(context)
    }
    /// For a caller that asks for the process of any server itself.
    pub async fn read_native(reader: &mut impl SqlServerSession) -> Result<Self> {
        let generation = reader
            .connection_generation()
            .filter(|generation| *generation > 0)
            .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let row = one(reader, &current_pool_identity_query()).await?;
        let (membership, at) = decode_membership(&row)?;
        let pool = membership.pool.ok_or_else(|| CollectionStop::SourceChanged.error())?;
        let database_id = crate::row::code::<u32>(&row, "database_id")?;
        if i64::from(database_id) != integer(&row, "selected_database_id")?
            || reader.connection_generation() != Some(generation)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let point = MssqlPoolCurrentPoint {
            pool: pool.identity,
            member: membership.route,
            database_id,
            database_name: text(&row, "database_name")?,
            engine_edition: crate::row::code::<u32>(&row, "pool_engine_edition")?,
            native_tier: crate::row::optional_text(&row, "native_tier")?,
            server_performance_state: optional_boolean(&row, "server_performance_state")?,
            database_writable: membership.writable,
            observed_at: at,
        };
        if !point.is_valid() {
            return Err(invalid_data());
        }
        // The membership projection must still contain the original permission result.
        integer(&row, "metadata_visibility")?;
        Ok(Self { point, process: None, generation })
    }
    pub fn check_transport(&self, reader: &impl SqlServerSession) -> Result<()> {
        if reader.connection_generation() != Some(self.generation) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
    /// The process is asked once. A connection doesn't outlive the process that serves it.
    pub async fn recheck(&self, reader: &mut impl SqlServerSession) -> Result<Self> {
        self.check_transport(reader)?;
        Ok(Self { process: self.process.clone(), ..Self::read_native(reader).await? })
    }
    pub fn confirms(&self, after: &Self, last_at: &str) -> bool {
        self == after && ObservationBounds::new(last_at, &after.point.observed_at).is_some()
    }
    pub fn partition(&self) -> SourcePartition {
        partition_of(&self.point.pool, self.process.as_deref())
    }
}

impl PartialEq for CurrentContext {
    fn eq(&self, other: &Self) -> bool {
        self.generation == other.generation && self.process == other.process && self.point.same_membership(&other.point)
    }
}
impl Eq for CurrentContext {}
