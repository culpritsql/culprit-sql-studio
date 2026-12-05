//! The explicitly selected boxed source reuses StateSource's same retained native owner and point budget.
use super::subject::Identity;
use super::*;
use culprit_core::Error;
use culprit_mssql_knowledge::{SqlServerVersion, declared_read::ReadRoute, suspect_pages::READ};

pub(in crate::telemetry) fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    let limit = &READ.recipe.budget;
    CollectionBudget {
        page_rows: request.page_rows.min(limit.page_rows),
        max_snapshot_rows: request.max_snapshot_rows.min(limit.max_snapshot_rows),
        page_bytes: request.page_bytes.min(limit.page_bytes),
        total_bytes: request.total_bytes.min(limit.total_bytes),
        max_pages: request.max_pages.min(limit.max_pages),
        max_queries: request.max_queries.min(limit.max_queries),
        statement_timeout_ms: request.statement_timeout_ms.min(limit.statement_timeout_ms),
        total_timeout_ms: request.total_timeout_ms.min(limit.total_timeout_ms),
        ..request.clone()
    }
}

fn version(owner: &crate::local_source::Context) -> SqlServerVersion {
    SqlServerVersion { edition: u32::try_from(owner.activity.edition).unwrap_or_default(), major: owner.activity.major }
}

pub(super) fn require_profile(identity: &Identity) -> Result<()> {
    if matches!(identity, Identity::LocalDatabase(owner) if READ.available_on(version(owner), ReadRoute::Selected)) {
        return Ok(());
    }
    Err(Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")))
}

pub(in crate::telemetry) async fn read<R: NativeRead>(
    reader: &mut R,
    owner: &crate::local_source::Context,
) -> Result<point::ReadOutcome> {
    let generation = reader.connection_generation();
    if !owner.is_qualified()
        || owner.activity.writable != Some(true)
        || generation.is_none_or(|generation| generation == 0)
        || generation != owner.connection_generation()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let facts = crate::operations::native::read(reader, crate::operations::native::Kind::SuspectPages, 1).await?;
    let crate::operations::native::Facts::SuspectPages(point) = facts else { return Err(invalid_data()) };
    if reader.connection_generation() != generation
        || point.row.native_database_id != owner.database_id
        || point.row.database != owner.activity.database.database
        || point.row.database_writable != owner.activity.writable
        || point.row.database_writable != Some(true)
        || ObservationBounds::new(&owner.activity.at, point.observed_at.as_str()).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(point::ReadOutcome::Observed(point::Records {
        values: vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            READ.source.name,
            point.key()?,
            culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::SuspectPagesSample(Box::new(point))),
        ))],
        // Complete native table snapshot only. The pure view separately withholds historical completeness.
        complete_scope: true,
        error_code: None,
        pool_settings_point: None,
    }))
}

#[cfg(test)]
mod tests;
