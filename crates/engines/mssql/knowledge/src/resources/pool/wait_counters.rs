//! Current pool membership must cover the whole capture, including an empty or partial body.
use super::{MssqlPoolCurrentAuthority, is_mssql_pool_shared_target, requires_pool_wait_authority};
use culprit_model::EngineId;
use culprit_protocol::ObservationReadContext;
use culprit_protocol::wait_semantics::{counters::WaitCounterRead, snapshot::WaitCounterAuthority};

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
