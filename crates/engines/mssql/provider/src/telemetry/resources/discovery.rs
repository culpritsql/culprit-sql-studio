//! Discover eligible collections only after observing the native shared resource.
use super::*;
use culprit_core::telemetry::{CollectionResource, ResourceDiscoveryRequest, TelemetryCollection};
pub(crate) async fn discover_resources(
    pool: Arc<Pool>,
    request: &ResourceDiscoveryRequest,
) -> Result<Vec<CollectionResource>> {
    request.budget.validate()?;
    if !matches!(request.kind, SharedResourceKind::Pool | SharedResourceKind::Instance) {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    let mut reader = Session::collection(pool, request.budget.clone())?;
    let result = discover_with_io(&mut reader, request).await;
    reader.finish(result).await
}

pub(super) async fn discover_with_io<R: NativeRead>(
    reader: &mut R,
    request: &ResourceDiscoveryRequest,
) -> Result<Vec<CollectionResource>> {
    let resources = match request.kind {
        SharedResourceKind::Pool => {
            description::ensure_supported(reader).await?;
            let (membership, observed_at) = resources::pool::identity(reader).await?;
            let pool = membership.pool;
            pool.into_iter()
                .map(|pool| CollectionResource {
                    collections: crate::telemetry::recipes::collections_for(
                        &pool.identity,
                        crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE,
                    ),
                    identity: pool.identity,
                    observed_at: observed_at.clone(),
                })
                .collect::<Vec<_>>()
        }
        SharedResourceKind::Instance => {
            let (instance, observed_at) = crate::instance::read(reader).await?;
            let mut collections =
                crate::telemetry::recipes::collections_for(&instance.identity, instance.engine_edition());
            if !crate::deadlocks::system_health::supported(&instance) {
                collections.retain(|collection| *collection != TelemetryCollection::DeadlockHistory);
            }
            vec![CollectionResource { identity: instance.identity, observed_at, collections }]
        }
        _ => {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
    };
    request.validate_result(&resources)?;
    Ok(resources)
}
