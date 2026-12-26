//! Register the replication check with the admitted owner's native inspection wording.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::replica_lag::ReplicaLagDiagnosis;

check!(ReplicaLagCheck: culprit_checks::replica_lag::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> ReplicaLagDiagnosis {
    let engine = source.engine();
    let own = crate::engines::replication::policy(&engine.id());
    ReplicaLagDiagnosis::bind(engine, own.map(|own| own.advice).unwrap_or_default())
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source))
}
