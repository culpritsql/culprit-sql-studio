//! Bind SQL Server Query Store settings to the owner's configuration cases.

use culprit_check_kit::{ConfigCase, Contributed};

use crate::SnapshotDraft as Snapshot;
use crate::analysis::checks::config::kit::Bound;
use culprit_model::engine_access::EngineAccess;
use culprit_portable_roster::engine_ids;

pub fn query_store_contribution(
    snapshot: &Snapshot,
    access: EngineAccess,
) -> culprit_model::Result<Option<Contributed<Vec<ConfigCase>>>> {
    access.require_owner(&snapshot.server.engine)?;
    access.require_owner(engine_ids::MSSQL)?;
    let window_statements = snapshot.workload.as_ref().map(|workload| workload.query_count);
    culprit_mssql::config_check::query_store::evaluated(&snapshot.settings, window_statements)
        .map(|cases| Ok(Bound::from_snapshot(snapshot, cases)?.into_contribution()))
        .transpose()
}
