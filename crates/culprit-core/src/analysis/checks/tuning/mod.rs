//! What the engine already knows: SQL Server's own tuning recommendations, forced plans that stopped applying, and
//! statements the application sends with literals baked in (so each is compiled and tracked on its own).

use crate::SnapshotDraft as Snapshot;

pub use crate::analysis::views::tuning::explain;
pub(crate) mod query_family;
pub(crate) mod scope;

pub(crate) use scope::plan_workload;

pub use crate::analysis::checks::mssql::tuning_advice::tuning_advice_info;
pub(crate) use crate::analysis::checks::mssql::tuning_advice::{
    TuningAdviceCheck, tuning_create_index_finding_id, tuning_drop_index_finding_id,
};
pub use query_family::query_family_info;
pub(crate) use query_family::{FamilyChecks, QueryFamilyCheck};

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[&TuningAdviceCheck, &QueryFamilyCheck];

/// Whether SQL Server's automatic plan correction (FORCE_LAST_GOOD_PLAN) runs for this database, as it reports it
/// (`actual_state`): `None` where the scan didn't read it.
pub(crate) fn automatic_plan_correction(snapshot: &Snapshot) -> Option<bool> {
    let option = snapshot
        .tuning
        .as_ref()?
        .automatic_tuning
        .iter()
        .find(|o| o.name.eq_ignore_ascii_case("FORCE_LAST_GOOD_PLAN"))?;
    Some(option.actual.eq_ignore_ascii_case("ON"))
}
