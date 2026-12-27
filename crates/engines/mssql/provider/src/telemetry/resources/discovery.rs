//! Discover eligible collections only after observing the native shared resource.
use super::*;
use culprit_mssql_knowledge::resources::DiscoveredResource;
use culprit_mssql_knowledge::resources::reads::history::capture::discover;
pub(crate) async fn discover_resources(
    pool: Arc<Pool>,
    kind: SharedResourceKind,
    budget: &CollectionBudget,
) -> Result<Option<DiscoveredResource>> {
    budget.validate()?;
    let mut reader = Session::collection(pool, budget.clone())?;
    let result = discover(&mut reader, kind).await;
    reader.finish_located(result, StoppedRead::ended()).await
}
