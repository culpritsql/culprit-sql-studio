//! Capture selected pool populations between two observations of the original membership.
use super::*;
use crate::resources::pool::native::Context;
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_mssql_knowledge::database_identity::profile;
use culprit_mssql_knowledge::resources::pool::{MssqlPoolNativeLimitation, MssqlPoolNativeScope};
use culprit_protocol::{CollectionTarget, SourcePartition};

// Azure profile1 + three native anchor/process/roster observations3x3 + five pressure admissions5
// + clerks1/scheduler-layout+rows2/counters1/files1/tempdb1 + the existing owned SET1 = 22.
const MAX_TOTAL_QUERIES: u32 = 22;
const MAX_CURRENT_ROWS: u32 = 10_000;
const MAX_PAGE_BYTES: u32 = 512 * 1024;
const MAX_TOTAL_BYTES: u32 = 8 * 1024 * 1024;
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 15_000;
const FAMILIES: [point::Family; 5] = [
    point::Family::MemoryClerks,
    point::Family::Schedulers,
    point::Family::PerformanceCounters,
    point::Family::FileIo,
    point::Family::Operation(crate::operations::native::Kind::Temp),
];

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: caller.max_queries.min(MAX_TOTAL_QUERIES),
        max_snapshot_rows: caller.max_snapshot_rows.min(MAX_CURRENT_ROWS),
        page_rows: caller.page_rows.min(MAX_CURRENT_ROWS),
        page_bytes: caller.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: caller.total_bytes.min(MAX_TOTAL_BYTES),
        statement_timeout_ms: caller.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS),
        total_timeout_ms: caller.total_timeout_ms.min(TOTAL_TIMEOUT_MS),
        ..caller.clone()
    }
}
pub(super) fn is_pool(subject: &CollectionSubject) -> bool {
    matches!(subject,CollectionSubject::Shared{resource} if resource.engine==culprit_mssql_knowledge::ID && resource.kind==SharedResourceKind::Pool)
}
pub(crate) struct Read {
    pub frame: OperationalFrame,
    pub owner: Context,
}
pub(crate) async fn read(
    reader: &mut impl NativeRead,
    requested: &SharedResourceIdentity,
    budget: &CollectionBudget,
) -> Result<Read> {
    profile::ensure_supported(reader).await?;
    let before = Context::read(reader).await?;
    if requested != &before.current.point.pool {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut rows = Populations::new(budget.max_snapshot_rows);
    let mut sources = Vec::new();
    for family in FAMILIES {
        let Some(_) = before.scope.observed() else {
            let code = match before.scope {
                MssqlPoolNativeScope::Unavailable { reason: MssqlPoolNativeLimitation::VisibilityUnavailable } => {
                    ErrorCode::PermissionDenied
                }
                _ => ErrorCode::Unsupported,
            };
            sources.push(StateSourceCoverage::unavailable(family.source().name.into(), code, None));
            continue;
        };
        let remaining = rows.remaining()?;
        before.current.check_transport(reader)?;
        crate::resources::admit_pool_resources(reader).await.map_err(crate::read::ReadError::into_error)?;
        before.current.check_transport(reader)?;
        let result = read_family(reader, family, &before, remaining.min(MAX_BUFFERED_FAMILY_ROWS)).await;
        if let Err(changed) = before.current.check_transport(reader) {
            return Err(result.err().unwrap_or(changed));
        }
        sources.push(rows.record(family, result)?);
    }
    let after = before.recheck(reader).await?;
    let authority = before.authority(&after)?;
    let frame = OperationalFrame {
        context: NativeReadContext {
            target: CollectionTarget::Shared(before.current.point.pool.clone()),
            partition: SourcePartition::Target,
            observed_from: before.current.point.observed_at.clone(),
            observed_until: after.current.point.observed_at.clone(),
            database_writable: None,
        },
        pool: Some(authority),
        sources,
        batches: rows.batches,
    };
    Ok(Read { frame, owner: before })
}
async fn read_family(
    reader: &mut impl NativeRead,
    family: point::Family,
    owner: &Context,
    limit: usize,
) -> Result<Option<OperationalBatch>> {
    match family {
        point::Family::PerformanceCounters => {
            let read = crate::performance::read_for_pool(reader, limit, owner).await?;
            Ok(Some(point::performance_batch(read)))
        }
        point::Family::FileIo => {
            let files = crate::storage_io::read_pool(reader, limit, owner).await?;
            if files.is_empty() {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            let (_, members) = owner.scope.observed().ok_or_else(invalid_data)?;
            let complete_scope = members
                .iter()
                .all(|member| files.iter().any(|file| file.native_database_id == member.database_id.to_string()));
            Ok(Some(OperationalBatch::new(
                family.source().name,
                culprit_mssql_knowledge::operations::current::OperationalPopulation::Files(files),
                complete_scope,
            )))
        }
        point::Family::MemoryClerks
        | point::Family::Schedulers
        | point::Family::Operation(crate::operations::native::Kind::Temp) => family.read(reader, limit, None).await,
        _ => Err(invalid_data()),
    }
}

#[cfg(any(test, feature = "native-test-support"))]
mod archive_fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub use archive_fixture::pool_operational_fixture;
#[cfg(test)]
mod tests;
