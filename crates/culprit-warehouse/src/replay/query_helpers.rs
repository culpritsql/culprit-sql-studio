//! Query assets learn only the selected recovery namespace through the ordinary paid metadata/session owner.
use super::{
    ArchiveDomain, EvidenceService, EvidenceSession,
    session::{MetadataAccounting, SessionUsage},
};
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReadMetrics;
use culprit_evidence::analytical::query_helpers::QueryHelperBinding;
use culprit_evidence::analytical::query_helpers::QueryHelperPolicy;
use culprit_evidence::delivery::object_store::TypedRecoveryReader;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::Result;
use culprit_read::cancellation::CollectionCancellation;
impl<D: ArchiveDomain> EvidenceService<D> {
    pub async fn query_helper_binding(
        &self,
        policy: QueryHelperPolicy,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
    ) -> Result<QueryHelperBinding> {
        self.session(budget, cancellation)?.query_helper_binding(policy).await
    }
}
impl<D: ArchiveDomain> EvidenceSession<'_, D> {
    pub async fn query_helper_binding(&mut self, policy: QueryHelperPolicy) -> Result<QueryHelperBinding> {
        let policy = &policy;
        self.perform(
            |_| policy.validate(),
            |service, budget, fence| async move {
                let accounting = MetadataAccounting::new(
                    service.recovery.clone(),
                    budget.max_queries,
                    budget.max_proof_bytes,
                    fence.clone(),
                );
                let root = TypedRecoveryReader::<D>::open(accounting.clone(), service.contract.clone()).await?;
                fence.check()?;
                let binding = QueryHelperBinding::new((*policy).clone(), &service.contract, root.id())?;
                let metrics = EvidenceReadMetrics { proof_bytes: accounting.work()?.bytes, ..Default::default() };
                Ok((binding, SessionUsage { metrics, candidate_rows: 0 }))
            },
        )
        .await
    }
}
