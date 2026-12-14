//! Register the replication check with the admitted owner's native inspection wording.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::replica_lag::ReplicaLagDiagnosis;

check!(ReplicaLagCheck: culprit_checks::replica_lag::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> ReplicaLagDiagnosis {
    ReplicaLagDiagnosis::bind(source.engine(), crate::native_spec(source.engine()).replica_lag_advice())
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source))
}
