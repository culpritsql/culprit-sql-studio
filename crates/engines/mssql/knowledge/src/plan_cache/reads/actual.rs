//! What actually happened, read from DMVs only: the last actual plan SQL Server kept for a query
//! (sys.dm_exec_query_plan_stats, 2019+) and the live progress of a running request (sys.dm_exec_query_profiles and
//! sys.dm_exec_query_statistics_xml). Nothing here runs the user's statement.

use crate::plan_cache::retained::RetainedPlanProvenance;
use crate::plan_capture::RetainedActualPlan;
use culprit_model::plan::PlanKind;
use culprit_model::{Error, ErrorCode, Result, t};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, RetainedActualPlanRequest};

pub mod retained;
use crate::plan_capture as mssql;
pub use crate::plan_capture::layout::{Availability, Layout};
use crate::probe::permission_hint;
use crate::session::SqlServerSession;
pub const SETTING_SQL: &str =
    "SELECT CAST(value AS int) AS value FROM sys.database_scoped_configurations WHERE name = 'LAST_QUERY_PLAN_STATS'";

pub const TURN_ON: &str = "ALTER DATABASE SCOPED CONFIGURATION SET LAST_QUERY_PLAN_STATS = ON;";

/// A Query Store id that isn't one.
pub fn ids_are_numbers() -> Error {
    Error::invalid(t!("provider.mssql.query_store_ids"))
}

fn numeric(id: &str) -> Result<&str> {
    let id = id.trim();
    if id.is_empty() || id.len() > 19 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ids_are_numbers());
    }
    Ok(id)
}

/// The plan cache can't be read with this login.
pub fn cache_unreadable() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("provider.mssql.actual.cache_unreadable")).with_hint(permission_hint())
}

/// The server predates sys.dm_exec_query_plan_stats.
pub fn needs_2019() -> Error {
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.actual.needs_2019"))
        .with_hint(t!("provider.mssql.actual.needs_2019.hint"))
}

/// LAST_QUERY_PLAN_STATS is off, or the cached plan holds no runtime counters.
pub fn not_kept() -> Error {
    Error::new(ErrorCode::Unsupported, t!("provider.mssql.actual.not_kept"))
        .with_hint(t!("provider.mssql.actual.not_kept.hint", statement = TURN_ON))
        .with_detail(culprit_model::ErrorDetail::ActualPlanStatisticsUnavailable)
}

/// No retained plan can be linked to this Query Store identity; absence alone cannot establish eviction.
pub fn no_matching_plan() -> Error {
    Error::not_found(t!("provider.mssql.actual.no_matching_plan"))
        .with_hint(t!("provider.mssql.actual.no_matching_plan.hint"))
}

pub async fn read_retained_plan<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &RetainedActualPlanRequest,
    maximum: usize,
) -> Result<RetainedActualPlan> {
    let before = crate::local_source::Context::read(reader, host, port).await?;
    if let Some(expected) = &request.expected_target {
        let target = CollectionTarget::from(before.activity.database.clone());
        if expected.telemetry_id()? != target.telemetry_id()? {
            return Err(CollectionStop::SourceChanged.error());
        }
    }
    let read = retained::read(reader, request, maximum).await?;
    let after = before.recheck(reader, host, port).await?;
    let context = before.completed(&after)?;
    let Some(row) = read.plan.as_ref() else {
        return Err(if read.setting_on == Some(false) { not_kept() } else { no_matching_plan() });
    };
    if row.context.database_id != before.database_id {
        return Err(CollectionStop::SourceChanged.error());
    }
    let provenance = RetainedPlanProvenance {
        read: context,
        statement: row.context.clone(),
        query: row.query.clone(),
        native_plan: row.native_plan.clone(),
    };
    let plan = plan_from_retained(read, &provenance.read)?;
    Ok(RetainedActualPlan { plan, provenance })
}

pub fn plan_from_retained(read: retained::Read, context: &NativeReadContext) -> Result<mssql::MssqlPlan> {
    let Some(row) = read.plan else {
        return Err(if read.setting_on == Some(false) { not_kept() } else { no_matching_plan() });
    };
    let xml = match row.payload {
        crate::query_store::reads::payload::Payload::Text(xml) => xml,
        crate::query_store::reads::payload::Payload::Unavailable(
            culprit_model::plan::PayloadUnavailable::Oversized,
        ) => {
            return Err(CollectionStop::ByteLimit.error());
        }
        crate::query_store::reads::payload::Payload::Unavailable(
            culprit_model::plan::PayloadUnavailable::NotCollected
            | culprit_model::plan::PayloadUnavailable::SourceUnavailable,
        ) => return Err(no_matching_plan()),
        crate::query_store::reads::payload::Payload::Unavailable(_) => return Err(not_kept()),
    };
    let mut plan = mssql::parse_cached_statement(
        &xml,
        mssql::CachedInputContext {
            statement: &row.context,
            module_parameters: row.module_parameters.as_ref(),
            text: row.statement.text(),
            origin: mssql::PlanInputOrigin::OriginalNative { read: Some(context) },
        },
    )?;
    if plan.kind != PlanKind::Actual {
        return Err(not_kept());
    }
    if row.current_type_schema.as_ref().is_some_and(|schema| {
        !culprit_model::ObservationBounds::new(&context.observed_from, &context.observed_until)
            .is_some_and(|bounds| bounds.contains(&schema.observed_at))
    }) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let facts = culprit_mssql_portable::plan::MssqlPlanFacts::with_current_type_schema(
        plan.native(),
        row.current_type_schema.map(Box::new),
    );
    plan.set_native(facts)?;
    plan.edit_portable(|plan| {
        plan.raw = None;
        Ok(())
    })?;
    mssql::clear_unrecorded_times(&mut plan)?;
    Ok(plan)
}

fn metadata_unavailable() -> Error {
    Error::new(ErrorCode::PermissionDenied, t!("provider.mssql.actual.metadata_unavailable"))
        .with_hint("GRANT VIEW DEFINITION TO [<user>];")
}
