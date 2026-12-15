//! PostgreSQL checks and check-side helpers.

pub(crate) mod checkpoint_pressure;
pub(crate) mod dead_rows;
pub(crate) mod hot_updates;
pub(crate) mod jit_overhead;
pub(crate) mod multixact_age;
pub(crate) mod parallel_worker_shortfall;
pub(crate) mod table_bloat;
pub(crate) mod xid_age;

pub(crate) fn data_cleanup_holders(snapshot: &crate::SnapshotDraft) -> Vec<culprit_model::resources::OpenTransaction> {
    snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.retention.as_ref())
        .map(culprit_postgres_knowledge::retention::RetentionSnapshot::data_cleanup_holders)
        .unwrap_or_default()
}

pub(crate) fn invalid_index_check<'a>(
    source: crate::ResolvedSnapshot<'a>,
    scans: &culprit_checks::indexes::filter_groups::PreparedScans<'a>,
) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 'a>>> {
    use culprit_check_kit::Contributed;
    use culprit_postgres_knowledge::family::invalid_index::{InvalidIndexCheck, InvalidIndexFacts};

    let snapshot = source.wire();
    let profile = source.engine().spec();
    if !(profile.check_support().index_usage_or_filtered
        && profile
            .server_policy(&snapshot.server)
            .is_ok_and(|policy| profile.inactive_index_state(policy) == culprit_model::IndexState::Invalid))
    {
        return Ok(None);
    }
    let catalog = scans.catalog();
    let ready = catalog.available();
    let watched_a_week = catalog.usage().covers_week();
    let covered_or_rebuilt = if ready && watched_a_week { scans.covered_or_rebuilt()? } else { Vec::new() };
    let base = catalog.base();
    let origin = super::indexes::diagnosis::catalog_origin(source)?;
    let invalid = InvalidIndexFacts {
        catalog_available: ready,
        watched_a_week,
        rate_days: catalog.reading().days,
        covered_or_rebuilt,
    };
    Ok(Some(Box::new(InvalidIndexCheck::bind(
        base,
        Contributed::new(origin, invalid),
        &culprit_checks::indexes::unused::DECLARATION,
    ))))
}
