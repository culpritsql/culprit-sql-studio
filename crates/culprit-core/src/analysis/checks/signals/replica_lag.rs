//! Register the replication check with the admitted owner's native inspection wording.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::replica_lag::ReplicaLagDiagnosis;
use culprit_model::finding::CheckInfo;
use culprit_model::t;

pub fn replica_lag_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::replica_lag::DECLARATION.info(
        engines.roster().engines(),
        t!("check.replica_lag.info.title"),
        t!("check.replica_lag.info.description"),
    )
}

check!(
    ReplicaLagCheck: replica_lag_info,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> ReplicaLagDiagnosis {
    ReplicaLagDiagnosis::bind(source.engine(), crate::native_spec(source.engine()).replica_lag_advice())
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source))
}
