//! The explicitly selected boxed source reuses StateSource's same retained native owner and point budget.
use super::subject::Identity;
use super::*;
use culprit_core::Error;
use culprit_core::facts::mssql::read_contract;
use culprit_mssql_knowledge::{
    SqlServerVersion,
    declared_read::ReadRoute,
    suspect_pages::{READ, SuspectPagesScope},
};
use culprit_protocol::{CollectionDescriptionFields, ObservationFrame};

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

pub(super) fn admit_header(snapshot: &StateSnapshotDescription, owner: &crate::local_source::Context) -> Result<()> {
    let scope = SuspectPagesScope::Selected {
        native_database: read_contract::native_identity(&owner.native_identity()?),
        database_writable: owner.activity.writable.ok_or_else(invalid_data)?,
    };
    (READ.admit)(&CollectionDescriptionFields {
        target: read_contract::database(&owner.activity.database).into(),
        partition: read_contract::partition(&owner.source_partition()?),
        source: READ.source_id(),
        observation: ObservationFrame::Snapshot {
            observed_from: culprit_model::UtcInstant::parse(&snapshot.observed_from)?,
            observed_until: culprit_model::UtcInstant::parse(&snapshot.observed_until)?,
            records: snapshot.records,
            sources: snapshot.sources.iter().map(read_contract::coverage).collect(),
        },
        continuity: culprit_model::time::SourceContinuity::Unverified,
        scope,
    })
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
    let crate::operations::native::Facts::SuspectPages(point) = &facts else { return Err(invalid_data()) };
    if reader.connection_generation() != generation
        || point.native_database_id != owner.database_id.to_string()
        || point.database != owner.activity.database.database
        || point.database_writable != owner.activity.writable
        || point.database_writable != Some(true)
        || ObservationBounds::new(&owner.activity.at, &point.observed_at).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(point::ReadOutcome::Observed(point::Records {
        values: facts
            .observations(crate::operations::native::Kind::SuspectPages)?
            .into_iter()
            .map(TelemetryRecord::Operational)
            .collect(),
        // Complete native table snapshot only. The pure view separately withholds historical completeness.
        complete_scope: true,
        error_code: None,
        pool_settings_point: None,
    }))
}

#[cfg(test)]
mod tests;
