//! Register the replication check with the admitted owner's native inspection wording.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::replica_lag::ReplicaLagDiagnosis;

check!(
    ReplicaLagCheck: culprit_checks::replica_lag::DECLARATION,
    kit = run,
    evidence = &[Evidence::Pressure { signal: None, timed_files: false, complete: false }],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> ReplicaLagDiagnosis {
    ReplicaLagDiagnosis::bind(source.engine(), crate::native_spec(source.engine()).replica_lag_advice())
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source))
}
