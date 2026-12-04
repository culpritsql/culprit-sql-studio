//! The host supplies the owner-specific projection. Replay does not choose an engine by itself.
use culprit_model::{EngineOwners, EngineRefusal, OwnerVisitor, Result};
pub use culprit_protocol::{MeaningKey, OperationalDomain, OperationalMeaning, OperationalRows, OperationalWindow};

pub fn populate<Domain: OperationalDomain>(
    access: crate::retained_access::RetainedAccess<'_>,
    read: &Domain::Read,
    snapshot: &mut Domain::Snapshot,
    projection: &dyn OperationalMeaning<Domain>,
) -> Result<()>
where
    Domain::Read: EngineOwners<culprit_model::EngineId>,
{
    let owner = access.owner().id();
    OwnerVisitor::walk(read, &mut |id| *id == owner).map_err(|_| EngineRefusal::InvalidSource)?;
    projection.populate(read, snapshot)
}
