//! What the engine already knows: SQL Server's own tuning recommendations, forced plans that stopped applying, and
//! statements the application sends with literals baked in (so each is compiled and tracked on its own).

pub(crate) use crate::analysis::indexes::leading_index;
pub(crate) use crate::analysis::support::*;
pub(crate) use crate::{
    Check, Finding, ForcedPlan, IndexStat, NodeKind, QueryStat, RecommendedIndex, SnapshotDraft as Snapshot,
    TuningRecommendation,
};
pub(crate) use culprit_model::finding::{Category, CheckInfo, Confidence, QueryRef, SubjectKind};
pub(crate) use culprit_model::{Capability, Fix, Metric, Severity, Unit, format};

pub use crate::analysis::views::tuning::explain;
pub(crate) mod query_family;
pub(crate) mod scope;

pub(crate) use scope::{can_change_plan, plan_workload, unpartitioned_workload};

pub use crate::analysis::checks::mssql::tuning_advice::*;
pub use query_family::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[&dyn Check] = &[&TuningAdviceCheck, &QueryFamilyCheck];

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
