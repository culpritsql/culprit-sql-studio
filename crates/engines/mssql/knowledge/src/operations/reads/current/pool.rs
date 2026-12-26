//! Capture selected pool populations between two observations of the original membership.
use super::*;
use crate::database_identity::profile;
use crate::resources::pool::{MssqlPoolNativeLimitation, MssqlPoolNativeScope};
use crate::resources::reads::history::pool::native::Context;
use culprit_model::{SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition};

const FAMILIES: [point::Family; 5] = [
    point::Family::MemoryClerks,
    point::Family::Schedulers,
    point::Family::PerformanceCounters,
    point::Family::FileIo,
    point::Family::Operation(crate::operations::reads::Kind::Temp),
];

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
    let mut rows = Populations::new(budget.max_snapshot_rows, rights::POOL_STATE);
    let mut sources = Vec::new();
    for family in FAMILIES {
        let Some(_) = before.scope.observed() else {
            let code = match before.scope {
                MssqlPoolNativeScope::Unavailable { reason: MssqlPoolNativeLimitation::VisibilityUnavailable } => {
                    ErrorCode::PermissionDenied
                }
                _ => ErrorCode::Unsupported,
            };
            let failure = SourceFailure::coded(code, rights::POOL_STATE);
            sources.push(StateSourceCoverage::unavailable(family.source().name.into(), failure, None));
            continue;
        };
        let remaining = match rows.remaining(family.source().name) {
            Ok(remaining) => remaining,
            Err(unread) => {
                sources.push(*unread);
                continue;
            }
        };
        before.current.check_transport(reader)?;
        crate::resources::reads::admission::admit_pool_resources(reader)
            .await
            .map_err(crate::session::ReadError::into_error)?;
        before.current.check_transport(reader)?;
        let result = read_family(reader, family, before, remaining.min(MAX_BUFFERED_FAMILY_ROWS)).await;
        if let Err(changed) = before.current.check_transport(reader) {
            return Err(result.err().unwrap_or(changed));
        }
        sources.push(rows.record(family, result)?);
    }
    let after = before.recheck(reader).await?;
    let authority = before.authority(&after)?;
    Ok(OperationalFrame {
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
            let complete_scope = members
                .iter()
                .all(|member| files.iter().any(|file| file.native_database_id == member.database_id.to_string()));
            Ok(Some(OperationalBatch::new(
                family.source().name,
                crate::operations::current::OperationalPopulation::Files(files),
                complete_scope,
            )))
        }
        point::Family::MemoryClerks
        | point::Family::Schedulers
        | point::Family::Operation(crate::operations::reads::Kind::Temp) => family.read(reader, limit, None).await,
        _ => Err(invalid_data()),
    }
}
