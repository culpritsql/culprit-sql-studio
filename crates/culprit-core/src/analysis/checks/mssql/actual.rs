//! Register the owner's actual-plan configuration diagnosis in the saved-report pipeline.

use crate::analysis::checks::maintenance::kit::{kit_entry, legacy_info};
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use crate::{Check, CheckPlans, EngineAccess, SnapshotDraft as Snapshot};
use culprit_check_kit::Check as _;
use culprit_model::{SnapshotBase, finding::CheckInfo, t};

pub(crate) use culprit_mssql::last_actual_plans::LastActualPlans as PortableLastActualPlans;

pub(crate) const CHECKS: &[&dyn Check] = &[&LastActualPlansCheck];

pub fn last_actual_plans_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    legacy_info(
        PortableLastActualPlans.declaration(),
        engines,
        t!("check.last_actual_plans.info.title"),
        t!("check.last_actual_plans.info.description"),
    )
}

fn prepare(_: &Snapshot, _: EngineAccess, _: CheckPlans<'_>, _: &SnapshotBase) -> PortableLastActualPlans {
    PortableLastActualPlans
}

kit_entry!(LastActualPlansCheck: last_actual_plans_info, decide = prepare, evidence = &[Evidence::Settings, Evidence::Query(QueryMeasure::Work)]);
