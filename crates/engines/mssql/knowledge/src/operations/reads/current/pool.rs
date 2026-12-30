//! Capture selected pool populations between two observations of the original membership.
use super::*;
use crate::database_identity::profile;
use crate::resources::pool::{MssqlPoolNativeLimitation, MssqlPoolNativeScope};
use crate::resources::reads::history::pool::native::Context;
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::CollectionTarget;

/// What a login needs for the state of the pool.
const RIGHTS: &[DeclaredRight] = reads::PoolOperational::RECIPE.rights.named;

/// In this order for the same reasons as those of a server.
pub(super) const FAMILIES: [point::Family; 5] = [
    point::Family::Schedulers,
    point::Family::Operation(crate::operations::reads::Kind::Temp),
    point::Family::PerformanceCounters,
    point::Family::FileIo,
    point::Family::MemoryClerks,
];

pub(super) fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    // Azure profile1 + three native anchor/process/roster observations3x3 + five pressure admissions5
    // + clerks1/scheduler-layout+rows2/counters1/files1/tempdb1 = 21. After a statement that ran out of time, the driver asks
    // for the state of its session = 22.
    const MAX_READER_QUERIES: u32 = 22;
    const MAX_CURRENT_ROWS: u32 = 10_000;
    const MAX_PAGE_BYTES: u32 = 512 * 1024;
    const MAX_TOTAL_BYTES: u32 = 8 * 1024 * 1024;
    const STATEMENT_TIMEOUT_MS: u32 = 1000;
    const TOTAL_TIMEOUT_MS: u32 = 15_000;
    CollectionBudget {
        max_queries: caller.max_queries.min(MAX_READER_QUERIES),
        max_snapshot_rows: caller.max_snapshot_rows.min(MAX_CURRENT_ROWS),
        page_rows: caller.page_rows.min(MAX_CURRENT_ROWS),
        page_bytes: caller.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: caller.total_bytes.min(MAX_TOTAL_BYTES),
        statement_timeout_ms: caller.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS),
        total_timeout_ms: caller.total_timeout_ms.min(TOTAL_TIMEOUT_MS),
        ..caller.clone()
    }
}

pub fn is_pool(subject: &CollectionSubject) -> bool {
    matches!(subject,CollectionSubject::Shared{resource} if resource.engine==crate::ID && resource.kind==SharedResourceKind::Pool)
}
pub(super) async fn observe_owner(
    reader: &mut impl SqlServerSession,
    requested: &SharedResourceIdentity,
) -> Result<Context> {
    profile::ensure_supported(reader).await?;
    let before = Context::read(reader).await?;
    if requested != &before.current.point.pool {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(before)
}

pub(super) async fn read(
    reader: &mut impl SqlServerSession,
    before: &Context,
    budget: &CollectionBudget,
) -> Result<OperationalFrame> {
    let mut rows = Populations::new(budget, Some(RIGHTS));
    let mut sources = Vec::new();
    for family in FAMILIES {
        let Some(_) = before.scope.observed() else {
            // Both are for the role that shows the state of the pool. A smaller one shows the counters and hides the start.
            let code = match before.scope {
                MssqlPoolNativeScope::Unavailable {
                    reason:
                        MssqlPoolNativeLimitation::VisibilityUnavailable
                        | MssqlPoolNativeLimitation::ProcessEpochUnavailable,
                } => ErrorCode::PermissionDenied,
                _ => ErrorCode::Unsupported,
            };
            let failure = SourceFailure::coded(code, RIGHTS);
            sources.push(StateSourceCoverage::unavailable(family.source().name.into(), failure, None));
            continue;
        };
        let room = match rows.room(family) {
            Ok(room) => room,
            Err(unread) => {
                sources.push(*unread);
                continue;
            }
        };
        before.current.check_transport(reader)?;
        let connection = reader.connection_generation();
        let admitted = crate::resources::reads::admission::admit_pool_resources(reader).await;
        before.current.check_transport(reader)?;
        let result = match admitted.map_err(crate::session::ReadError::into_error) {
            Ok(_) => read_family(reader, family, before, room).await,
            Err(error) => Err(error),
        };
        if let Err(changed) = before.current.check_transport(reader) {
            return Err(result.err().unwrap_or(changed));
        }
        sources.push(rows.record(family, result, reader.still_holds(connection))?);
    }
    let after = before.recheck(reader).await?;
    let authority = before.authority(&after)?;
    Ok(OperationalFrame {
        context: NativeReadContext {
            target: CollectionTarget::Shared(before.current.point.pool.clone()),
            partition: before.partition(),
            observed_from: before.current.point.observed_at.clone(),
            observed_until: after.current.point.observed_at.clone(),
            database_writable: None,
        },
        pool: Some(authority),
        shared_with: None,
        sources,
        batches: rows.batches,
    })
}
async fn read_family(
    reader: &mut impl SqlServerSession,
    family: point::Family,
    owner: &Context,
    limit: usize,
) -> Result<Option<OperationalBatch>> {
    match family {
        point::Family::PerformanceCounters => {
            let read = crate::resources::reads::performance::read_for_pool(reader, limit, owner).await?;
            Ok(Some(point::performance_batch(read)))
        }
        point::Family::FileIo => {
            let files = crate::resources::reads::storage_io::read_pool(reader, limit, owner).await?;
            if files.is_empty() {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            let (_, members) = owner.scope.observed().ok_or_else(invalid_data)?;
            let has_all = members
                .iter()
                .all(|member| files.iter().any(|file| file.native_database_id == member.database_id.to_string()));
            Ok(Some(OperationalBatch::new(
                family.source().name,
                crate::operations::current::OperationalPopulation::Files(files),
                point::unless(has_all, WhyPartial::LeftOut),
            )))
        }
        point::Family::MemoryClerks
        | point::Family::Schedulers
        | point::Family::Operation(crate::operations::reads::Kind::Temp) => family.read(reader, limit, None).await,
        _ => Err(invalid_data()),
    }
}
