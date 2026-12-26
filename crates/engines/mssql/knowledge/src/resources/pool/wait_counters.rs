//! Current pool membership must cover the whole capture, including an empty or partial body.
use super::{MssqlPoolCurrentAuthority, is_mssql_pool_shared_target, recorded_authority, requires_pool_wait_authority};
use crate::{dataset::MssqlDataset, facts::snapshot::OwnSource};
use culprit_model::{EngineId, Result};
use culprit_protocol::wait_semantics::{counters::WaitCounterRead, snapshot::WaitCounterAuthority};
use culprit_protocol::{
    CollectionStop, DatasetFields, ObservationReadContext, StateSnapshotDescription,
    captured_snapshot::OperationalSource,
    own_rows::HostSource,
    wait_semantics::{WaitCounterObservation, snapshot::WaitCounterSnapshot},
};

impl WaitCounterAuthority for MssqlPoolCurrentAuthority {
    fn accepts(authority: Option<&Self>, read: &WaitCounterRead<'_>, owner: Option<&EngineId>) -> bool {
        let native = read.context().and_then(ObservationReadContext::native);
        let pool = native.is_some_and(|context| is_mssql_pool_shared_target(&context.target));
        let Some(authority) = authority else {
            return !pool
                && owner.is_none_or(|owner| {
                    !read.observations().iter().any(|row| requires_pool_wait_authority(owner, row.scope))
                });
        };
        pool && native.is_some_and(|context| authority.matches_context(context))
            && authority.accepts_sources(read.sources())
            && read.observations().iter().all(|row| authority.accepts_wait_counter(&row.source, row.scope, &row.reset))
    }
}

type Header<Source> =
    StateSnapshotDescription<DatasetFields<<Source as OperationalSource<<Source as HostSource>::Row>>::NativeDataset>>;

pub(super) fn recorded_header<Source: OwnSource>(source: &Source) -> Option<&Header<Source>> {
    source.operational_header().filter(|snapshot| {
        source.target_partition().0.engine() == crate::ID
            && snapshot.dataset == DatasetFields::Native(MssqlDataset::WaitCounters.into())
    })
}

/// The counters of a capture, with the pool that it asked about.
pub fn snapshot(
    source: &impl OwnSource,
    observations: Vec<WaitCounterObservation>,
    read_complete: bool,
) -> Result<WaitCounterSnapshot<MssqlPoolCurrentAuthority>> {
    let Some(header) = recorded_header(source) else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    let read = WaitCounterSnapshot {
        context: Some(ObservationReadContext::Native { context: Box::new(source.operational_context()?) }),
        pool_current: recorded_authority(source)?.cloned().map(Box::new),
        sources: header.sources.clone(),
        observations,
        read_complete,
    };
    if read.checked_for(&crate::ID, &crate::wait_policy::RULES).is_none() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(read)
}
