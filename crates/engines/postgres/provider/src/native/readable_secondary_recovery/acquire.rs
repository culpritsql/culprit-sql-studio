//! Bracket a selected request and both recovery endpoints on one connection generation.

use crate::{
    native::{
        self, activity as native_activity,
        local_context::{self, Context, SameConnection},
        metadata::{self, Metadata},
    },
    read::{NativeRead, QueryRead},
};
use culprit_model::{
    Error, ErrorCode, Result,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    time::canonical_time,
};
use culprit_postgres_knowledge::secondary_recovery::RecoveryRead;
use culprit_protocol::{CollectionBudget, CollectionStop, LocalResourceReadScope, request_work::RequestOrigin};
use culprit_read::NativeProfileGuard;
async fn actor<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    original: RequestOrigin<'_>,
    budget: &CollectionBudget,
) -> Result<native_activity::ActivityFrame> {
    let pid = original.actor.session.id.parse::<u32>().map_err(|_| native::invalid())?;
    native_activity::observe_rows(
        reader,
        &native_activity::target_query(true, pid, "'client backend'", ""),
        &meta.database_oid_string(),
        budget,
    )
    .await
}
fn request_state(frame: &native_activity::ActivityFrame, original: RequestOrigin<'_>) -> Result<BlockingRequestState> {
    match frame.records.as_slice() {
        [] => Ok(BlockingRequestState::Missing),
        [record] => {
            let row = record.facts.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            Ok(if &row.key == original.actor && row.statement_identity.as_ref() == Some(original.statement_identity) {
                BlockingRequestState::SameStatement
            } else {
                BlockingRequestState::Changed
            })
        }
        _ => Err(native::invalid()),
    }
}

pub(crate) struct RecoverySelection<'a> {
    pub execution: &'a LocalResourceReadScope,
    pub original: RequestOrigin<'a>,
    pub budget: &'a CollectionBudget,
}
pub(crate) async fn capture<R: NativeRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    selection: RecoverySelection<'_>,
    profile: Option<&NativeProfileGuard>,
    required_major: Result<Option<u32>>,
) -> Result<RecoveryRead> {
    let RecoverySelection { execution, original, budget } = selection;
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    let opening = reader.connection_generation();
    let meta = Box::new(Box::pin(metadata::activity(reader, host, port)).await?);
    if meta.version / 10000 != 18 || !meta.standby {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !meta.full_visibility {
        return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
    }
    if let Some(major) = required_major?
        && major != meta.version / 10_000
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let generation =
        reader.connection_generation().filter(|id| *id > 0).ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    if opening.is_some_and(|id| id != generation) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut held = SameConnection::new(reader, generation);
    let reader = &mut held;
    let owner = Box::new(
        Box::pin(Context::observe(reader, &meta)).await?.ok_or_else(|| CollectionStop::SourceUnavailable.error())?,
    );
    let initial = owner.read_context()?;
    if !execution.matches_context(&initial) || !original.matches_scope(&initial) {
        return Err(CollectionStop::SourceChanged.error());
    }
    if let Some(profile) = profile {
        profile.bind_native(&initial, reader.connection_generation())?;
    }
    let first = Box::pin(actor(reader, &meta, original, budget)).await?;
    let state = request_state(&first, original)?;
    let (before, after, end) = if state == BlockingRequestState::SameStatement {
        let before = Box::pin(native::readable_secondary_recovery::read(reader, &meta, original.actor)).await?;
        let after = Box::pin(native::readable_secondary_recovery::read(reader, &meta, original.actor)).await?;
        let end = Box::pin(actor(reader, &meta, original, budget)).await?;
        (Some(before), Some(after), Some(end))
    } else {
        (None, None, None)
    };
    let completion = Box::pin(local_context::complete(reader, host, port, &meta, Some(&owner))).await?;
    if !completion.full_visibility
        || !execution.matches_context(&completion.context)
        || reader.connection_generation() != Some(generation)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    if let Some(profile) = profile {
        profile.verify_final(&completion.context, reader.connection_generation())?;
    }
    let (binding, membership) = match state {
        BlockingRequestState::SameStatement => (FocusedRequestBinding::Matched, FocusedRequestMembership::Observed),
        BlockingRequestState::Missing => {
            (FocusedRequestBinding::ParticipantMissing, FocusedRequestMembership::NotObserved)
        }
        _ => (FocusedRequestBinding::ParticipantChanged, FocusedRequestMembership::NotObserved),
    };
    Ok(RecoveryRead {
        context: completion.context,
        focus: Box::new(original.into_owned()),
        observed_at: canonical_time(&first.at)?,
        checked_until: canonical_time(end.as_ref().map_or(first.at.as_str(), |frame| frame.at.as_str()))?,
        binding,
        membership,
        request_end: end
            .as_ref()
            .map(|frame| request_state(frame, original))
            .transpose()?
            .unwrap_or(BlockingRequestState::NotRead),
        before,
        after,
    })
}

const MAX_QUERIES: u32 = 9; // metadata/member2 + actor1 + endpoint2 + actor1 + final metadata/member2 + SET1
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;
const MAX_TOTAL_BYTES: u32 = 256 * 1024;
const MAX_PAGE_BYTES: u32 = 64 * 1024;
const MAX_RECORDS: u32 = 1;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut value = requested.clone();
    value.max_queries = value.max_queries.min(MAX_QUERIES);
    value.max_snapshot_rows = value.max_snapshot_rows.min(MAX_RECORDS);
    value.page_rows = value.page_rows.min(MAX_RECORDS);
    value.statement_timeout_ms = value.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    value.total_timeout_ms = value.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    value.total_bytes = value.total_bytes.min(MAX_TOTAL_BYTES);
    value.page_bytes = value.page_bytes.min(MAX_PAGE_BYTES).min(value.total_bytes);
    value
}
