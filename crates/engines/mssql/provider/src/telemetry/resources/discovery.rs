//! Discover eligible collections only after observing the native shared resource.
use super::*;
use culprit_mssql_knowledge::database_identity::profile;
use culprit_mssql_knowledge::resources::DiscoveredResource;
pub(crate) async fn discover_resources(
    pool: Arc<Pool>,
    kind: SharedResourceKind,
    budget: &CollectionBudget,
) -> Result<Option<DiscoveredResource>> {
    budget.validate()?;
    if !matches!(kind, SharedResourceKind::Pool | SharedResourceKind::Instance) {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    let mut reader = Session::collection(pool, budget.clone())?;
    let result = discover_with_io(&mut reader, kind).await;
    reader.finish(result).await
}

pub(super) async fn discover_with_io<R: NativeRead>(
    reader: &mut R,
    kind: SharedResourceKind,
) -> Result<Option<DiscoveredResource>> {
    match kind {
        SharedResourceKind::Pool => {
            profile::ensure_supported(reader).await?;
            let (membership, observed_at) = resources::pool::identity(reader).await?;
            Ok(membership.pool.map(|pool| DiscoveredResource {
                identity: pool.identity,
                observed_at,
                engine_edition: crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE,
                instance_system_health_supported: None,
            }))
        }
        SharedResourceKind::Instance => {
            let (instance, observed_at) = crate::instance::read(reader).await?;
            Ok(Some(DiscoveredResource {
                engine_edition: instance.engine_edition(),
                instance_system_health_supported: Some(crate::deadlocks::system_health::supported(&instance)),
                identity: instance.identity,
                observed_at,
            }))
        }
        _ => Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        )),
    }
}
