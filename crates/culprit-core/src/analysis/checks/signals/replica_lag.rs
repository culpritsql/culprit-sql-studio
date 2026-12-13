//! Register the replication check with the admitted owner's native inspection wording.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_checks::replica_lag::ReplicaLagDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, t};

const ID: &str = "replica-lag";

pub fn replica_lag_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.replica_lag.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.replica_lag.info.description"),
    }
}

check!(
    ReplicaLagCheck: replica_lag_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> ReplicaLagDiagnosis {
    ReplicaLagDiagnosis::bind(
        CheckId::parse(ID).expect("declared check ID"),
        source.engine(),
        crate::native_spec(source.engine()).replica_lag_advice(),
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source))
}
