//! Query assets learn only the selected recovery namespace through the ordinary paid metadata/session owner.
use super::{ArchiveDomain, EvidenceService, EvidenceSession, session::SessionUsage};
use culprit_evidence::analytical::evidence::CollectedEvidenceMetrics;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::query_helpers::QueryHelperBinding;
use culprit_evidence::analytical::query_helpers::QueryHelperPolicy;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::Result;
use tokio_util::sync::CancellationToken;
impl<D: ArchiveDomain> EvidenceService<D> {
    pub async fn query_helper_binding(
        &self,
        policy: QueryHelperPolicy,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<QueryHelperBinding> {
        self.session(budget, cancellation)?.query_helper_binding(policy).await
    }
}
impl<D: ArchiveDomain> EvidenceSession<'_, D> {
    pub async fn query_helper_binding(&mut self, policy: QueryHelperPolicy) -> Result<QueryHelperBinding> {
        let (policy, archive) = (&policy, self.archive());
        self.perform(
            |_| policy.validate(),
            |service, budget, fence| async move {
                let (root, accounting) = archive.open(budget, &fence).await?;
                fence.check()?;
                let binding = QueryHelperBinding::new((*policy).clone(), &service.contract, root.id())?;
                let metrics = CollectedEvidenceMetrics { proof_bytes: accounting.work()?.bytes, ..Default::default() };
                Ok((binding, SessionUsage { metrics, candidate_rows: 0 }))
            },
        )
        .await
    }
}
