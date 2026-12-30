//! CLI selection is presentation over the same window result, then one continuation of its paid session.
use super::{
    ArchiveDomain, BTreeMap, CancellationToken, DeliveryProblem, EvidenceReadBudget, EvidenceService,
    PublishedResourceSelector, Result, WarehouseArtifactQuery, WarehouseArtifactReport, WarehouseArtifactTextRead,
};
use crate::replay::{NamedWindowQuery, WindowArtifactChoice};
use culprit_evidence::reader_contract::archive::artifact_choices;

fn choice_query(
    choice: &WindowArtifactChoice<'_>,
    resource: &PublishedResourceSelector,
) -> Result<WarehouseArtifactQuery> {
    let references = choice
        .references
        .iter()
        .map(|reference| reference.key().map(|key| (key, (**reference).clone())))
        .collect::<Result<BTreeMap<_, _>>>()?
        .into_values()
        .collect();
    let query = WarehouseArtifactQuery {
        resource: resource.clone(),
        references,
        full_payloads: true,
        text: WarehouseArtifactTextRead::Complete,
        expected_sql_sha256: choice.sql_sha256.map(str::to_owned),
    };
    query.validate()?;
    Ok(query)
}

impl<D: ArchiveDomain> EvidenceService<D> {
    /// Deliberate complete detail action. Resource-name discovery, window selection, ancestry and detail all share
    /// one action budget/deadline. No hidden read after the CLI's numbered selection receives a fresh allowance.
    pub async fn window_artifact_named(
        &self,
        request: &NamedWindowQuery<'_>,
        detail: usize,
        budget: EvidenceReadBudget,
        token: &CancellationToken,
    ) -> Result<WarehouseArtifactReport<D::Plan>> {
        if detail == 0 || budget.recovery_payloads.is_none() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let mut session = self.session(budget, token)?;
        let (query, servers) = super::super::incidents::window::resolve_named(&mut session, request).await?;
        let window = Box::pin(super::super::incidents::window::select(self, &query, servers, budget, session)).await?;
        let choices = artifact_choices(window.incidents(), window.published());
        let choice = choices.get(detail - 1).ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        let selected = choice_query(choice, &query.resource)?;
        let mut session = window.into_session();
        Box::pin(super::read(&mut session, &selected, &self.roster)).await
    }
}
