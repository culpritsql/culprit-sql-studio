//! Bracket a selected request and both recovery endpoints on one connection generation.

use crate::reads::native::{
    self, activity as native_activity,
    local_context::{self, Context, SameConnection},
    metadata::{self, Metadata},
};
use crate::reads::{
    asked_server::Selected,
    declaration::{DeclaredRecipe, Fills, OwnRead, SINCE_15, TELEMETRY, check_release},
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::Answers,
    fixtures::{
        replication_rows::native_row,
        scripted::{AT, COUNTED_SINCE},
        sessions,
    },
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    own_scans::DatabaseAnalysis,
    replication::ReplayPauseAccess,
    secondary_recovery::{self, RecoveryRead},
};
use culprit_model::{
    Error, ErrorCode, Result,
    derived_diagnosis::EvidenceUse,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    releases::Releases,
    time::canonical_time,
};
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::text_query::ReadBinding;
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, LocalResourceReadScope, READABLE_SECONDARY_RECOVERY_SOURCE,
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    request_work::RequestOrigin,
    saved_scan::ScanUse,
};

async fn actor<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    original: RequestOrigin<'_>,
    budget: &CollectionBudget,
) -> Result<native_activity::ActivityFrame> {
    let pid = original.actor.session.id.parse::<u32>().map_err(|_| native::invalid())?;
    native_activity::observe_rows(
        reader,
        &native_activity::actor_query(meta.version, pid, ""),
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
            Ok(if &row.key == original.actor && row.statement_identity.as_ref() == original.statement_identity {
                BlockingRequestState::SameStatement
            } else {
                BlockingRequestState::Changed
            })
        }
        _ => Err(native::invalid()),
    }
}

pub struct RecoverySelection<'a> {
    pub execution: &'a LocalResourceReadScope,
    pub original: RequestOrigin<'a>,
    pub budget: &'a CollectionBudget,
}
pub async fn capture<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    selection: RecoverySelection<'_>,
    profile: Option<&dyn ReadBinding>,
    approved: Result<Option<Releases>>,
) -> Result<RecoveryRead> {
    let RecoverySelection { execution, original, budget } = selection;
    if let Some(profile) = profile {
        profile.ensure_active()?;
    }
    let opening = reader.connection_generation();
    let meta = Box::new(Box::pin(metadata::activity(reader, host, port)).await?);
    check_release(approved?, meta.version)?;
    check_release(Some(SINCE_15), meta.version)?;
    if !meta.standby {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !meta.full_visibility {
        return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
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
    if !execution.accepts_answer(&initial, None) || !original.matches_scope(&initial) {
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
    if !completion.full_visibility {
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

/// The session's own setup, two database and member bounds, two actor reads and both recovery endpoints.
const LIMIT: CollectionBudget = CollectionBudget {
    max_queries: 9,
    max_snapshot_rows: 1,
    page_rows: 1,
    total_bytes: 256 * 1024,
    page_bytes: 64 * 1024,
    ..TELEMETRY
};

/// What the recovery of a standby did to one of its requests.
pub struct SecondaryRecovery;

impl DeclaredRecipe for SecondaryRecovery {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.readable-secondary-recovery"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::Measured(SINCE_15),
        on_standby: OnStandby::Answers,
        sources: &[READABLE_SECONDARY_RECOVERY_SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        let conflicts = serde_json::json!({
            "datid": "16384", "datname": "shop", "confl_lock": 1, "stats_reset": COUNTED_SINCE, "observed_at": AT,
            "postmaster_started_at": "2026-11-14T00:00:00Z", "stats_fetch_consistency": "cache",
        });
        let recovery = serde_json::json!({
            "kind": "standby", "name": "this server", "server_version_num": version.to_string(),
            "read_database_oid": "16384", "read_standby": true, "observed_at": AT, "full_visibility": true,
            "receive_lsn": "0/2000", "replay_lsn": "0/1000", "behind": "4096", "receiver": "streaming",
            "streaming_configured": true, "delay_s": "0",
        });
        let points = [
            native_row("pg_stat_database_conflicts", "16384", conflicts),
            native_row("pg_recovery", "local", recovery),
        ];
        Answers::default().to(["pg_recovery_process"], points).or(sessions::selected(version))
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "after": { "replay": { "measurements": { "properties": { "name": "this server" } } } } })
    }
}

impl OwnRead for SecondaryRecovery {
    const FILLS: Fills = Fills::Dataset(DatasetFields::ReadableSecondaryRecovery);
    fn statements(_: &CollectionBudget, version: &u32) -> Result<Vec<String>> {
        let Selected { mut statements, database, actor } = Selected::on(*version)?;
        for pause in ReplayPauseAccess::ALL {
            let (sql, _) = secondary_recovery::recovery_query(*version, true, &database, pause, &actor)?;
            if !statements.contains(&sql) {
                statements.push(sql);
            }
        }
        Ok(statements)
    }
}
