use super::*;
use crate::failure::journal_failure;
use culprit_model::locate_error;

pub(in crate::outbox) fn pin_focus(
    tx: &Transaction<'_>,
    capture: &str,
    prerequisites: impl IntoIterator<Item = String>,
) -> Result<()> {
    let owner = format!("focus:{capture}");
    for parent in prerequisites {
        tx.execute("INSERT INTO diagnostic_pins VALUES(?1,?2)", params![owner, parent])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    Ok(())
}

pub(in crate::outbox) fn prepare_commit(
    tx: &Transaction<'_>,
    capture: &super::super::journal::Capture,
    validated: &ValidatedCapture,
) -> Result<()> {
    let source = validated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let parent = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    if counter_history_barrier(source) {
        super::super::automatic_synthesis::pin_diagnostic_history(
            tx,
            &parent,
            source,
            &validated.manifest.started_at,
            validated.manifest.finished_at.as_deref().ok_or_else(|| locate_error!(integrity()))?,
        )?;
    }
    if eligible_manifest(source, validated.manifest.investigation.as_ref(), &validated.manifest.references)? {
        let investigation = encode_investigation(validated.manifest.investigation.as_ref())?;
        let parent_json = encode(&parent)?;
        let source_json = encode(source)?;
        let charge = input_metadata_charge(&parent_json, &source_json, &capture.connection, investigation.as_deref())?;
        tx.execute("INSERT INTO diagnostic_inputs(observation_id,controller_version,parent_json,source_json,connection,acknowledged,restored_json,charged_bytes,lineage_json) VALUES(?1,?2,?3,?4,?5,0,NULL,?6,?7)",
            params![capture.identity.observation_id, DIAGNOSTIC_CONTROLLER_VERSION, parent_json, source_json, capture.connection, super::super::journal::bytes_to_sql(charge)?, investigation]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        pin(tx, &format!("input:{}", capture.identity.observation_id), &capture.identity.observation_id)?;
        super::super::automatic_synthesis::pin_diagnostic_history(
            tx,
            &parent,
            source,
            &validated.manifest.started_at,
            validated.manifest.finished_at.as_deref().ok_or_else(|| locate_error!(integrity()))?,
        )?;
        if let Some(intent) = investigation_intent(source, validated.manifest.investigation.as_ref())? {
            match &intent.execution {
                DiagnosticExecutionBinding::Shared { owner } => {
                    pin(tx, &format!("focus:{}", capture.identity.observation_id), &owner.capture.observation_id)?;
                }
                DiagnosticExecutionBinding::NativeRead { .. } => {
                    super::focus_pins::pin_source_read_result(tx, &intent, &capture.identity)?;
                }
                DiagnosticExecutionBinding::Database => (),
            }
        }
    } else if capture.request.focus().is_some() {
        // A manual shared result has no controller step to consume it. Keep its original parent until this
        // immutable native result is archived, using the existing archive-owned pin release.
        tx.execute(
            "INSERT OR IGNORE INTO diagnostic_pins SELECT ?1,observation_id FROM diagnostic_pins WHERE owner=?2",
            params![
                format!("derived:{}", capture.identity.observation_id),
                format!("focus:{}", capture.identity.observation_id)
            ],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        tx.execute(
            "DELETE FROM diagnostic_pins WHERE owner=?1",
            [format!("focus:{}", capture.identity.observation_id)],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    if capture.request.collection() == TelemetryCollection::Diagnostics {
        complete_step(tx, capture, validated)?;
    }
    Ok(())
}

fn complete_step(
    tx: &Transaction<'_>,
    capture: &super::super::journal::Capture,
    validated: &ValidatedCapture,
) -> Result<()> {
    let (input_id, scope, expected, update, update_digest): (String, String, Option<String>, String, String) = tx
        .query_row(
            "SELECT input_id,controller_key,expected_head,update_json,update_digest FROM diagnostic_steps WHERE observation_id=?1",
            [&capture.identity.observation_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let update: DiagnosticUpdate = decode(&update)?;
    let checkpoint = validated.diagnostic_checkpoint.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    if checkpoint != &update.checkpoint
        || validated.diagnostic_revisions != update.revisions
        || update.replay_digest()? != update_digest
    {
        return Err(locate_error!(integrity()));
    }
    let current: Option<String> = tx
        .query_row("SELECT observation_id FROM diagnostic_heads WHERE controller_key=?1", [&scope], |row| row.get(0))
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if current != expected {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    validate_transition(tx, &scope, &update)?;
    let head_owner = format!("head:{scope}");
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [&head_owner])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    for reference in checkpoint_references(checkpoint) {
        pin(tx, &head_owner, &reference.capture.observation_id)?;
    }
    for episode in &checkpoint.episodes {
        if let Some(recovery) = &episode.recovery {
            pin(tx, &head_owner, &recovery.capture().capture.observation_id)?;
        }
        for result in episode.source_read_captures() {
            pin(tx, &head_owner, &result.capture.observation_id)?;
        }
    }
    pin(tx, &head_owner, &capture.identity.observation_id)?;
    let result = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
        source_scope_id: validated.range()?.scope_id,
    };
    tx.execute("INSERT INTO diagnostic_heads VALUES(?1,?2,?3,?4,?5) ON CONFLICT(controller_key) DO UPDATE SET controller_version=excluded.controller_version,observation_id=excluded.observation_id,checkpoint_json=excluded.checkpoint_json,capture_json=excluded.capture_json",
        params![scope,checkpoint.controller_version, capture.identity.observation_id, encode(checkpoint)?,encode(&result)?]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute("DELETE FROM diagnostic_episodes WHERE controller_key=?1", [&scope])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    for episode in &checkpoint.episodes {
        tx.execute(
            "INSERT INTO diagnostic_episodes VALUES(?1,?2,?3,?4)",
            params![scope, episode.id, episode.revision, encode(episode)?],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    super::original_history::record_original_groups(tx, &capture.identity, &update.revisions)?;
    let derived_owner = format!("derived:{}", capture.identity.observation_id);
    tx.execute(
        "INSERT OR IGNORE INTO diagnostic_pins SELECT ?1,observation_id FROM diagnostic_pins WHERE owner=?2",
        params![derived_owner, format!("original-history:{input_id}")],
    )
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [format!("original-history:{input_id}")])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    for revision in &update.revisions {
        for reference in [&revision.episode.first, &revision.episode.latest]
            .into_iter()
            .chain(revision.episode.peak.iter())
            .chain(revision.episode.report.iter().flat_map(DiagnosticReport::references))
        {
            pin(tx, &derived_owner, &reference.capture.observation_id)?;
        }
    }
    for reference in update.revisions.iter().flat_map(|revision| &revision.inputs) {
        pin(tx, &derived_owner, &reference.capture.observation_id)?;
    }
    for result in update.revisions.iter().flat_map(|revision| revision.episode.source_read_captures()) {
        pin(tx, &derived_owner, &result.capture.observation_id)?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO diagnostic_pins SELECT ?1,observation_id FROM diagnostic_pins WHERE owner=?2",
        params![derived_owner, format!("focus:{input_id}")],
    )
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [format!("focus:{input_id}")])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let acknowledged = tx
        .execute(
            "UPDATE diagnostic_inputs SET acknowledged=1,evidence_only=0 WHERE observation_id=?1 AND controller_version=?2",
            params![input_id, checkpoint.controller_version],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if acknowledged != 1 {
        return Err(locate_error!(integrity()));
    }
    tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [format!("input:{input_id}")])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    tx.execute(
        "UPDATE diagnostic_steps SET result_json=?1 WHERE observation_id=?2",
        params![encode(&result)?, capture.identity.observation_id],
    )
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let limits: OutboxLimits = tx
        .query_row("SELECT limits_json FROM metadata", [], |row| row.get::<_, String>(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
        .and_then(|json| decode(&json))?;
    let bytes = super::super::journal::capture_bytes(tx)?
        .checked_add(super::super::journal::metadata_bytes(tx)?)
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))?;
    if bytes > limits.max_bytes {
        return Err(locate_error!(problem(OutboxProblem::Capacity)));
    }
    super::retirement::compact(tx)
}

pub(in crate::outbox) fn validate_transition(
    tx: &rusqlite::Connection,
    scope: &str,
    update: &DiagnosticUpdate,
) -> Result<()> {
    if !update.checkpoint.is_valid()
        || update.revisions.len() > MAX_DIAGNOSTIC_EPISODES
        || encode(&update.checkpoint)?.len() > MAX_CHECKPOINT_BYTES
    {
        return Err(locate_error!(integrity()));
    }
    let mut previous = BTreeMap::new();
    let mut query = tx
        .prepare("SELECT episode_id,episode_json FROM diagnostic_episodes WHERE controller_key=?1 LIMIT ?2")
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let rows = query
        .query_map(params![scope, (MAX_DIAGNOSTIC_EPISODES + 1) as u32], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    for row in rows {
        let (id, json) = row.map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let episode: DiagnosticEpisode = decode(&json)?;
        if !episode.is_valid()
            || episode.id != id
            || previous.insert(id, episode).is_some()
            || previous.len() > MAX_DIAGNOSTIC_EPISODES
        {
            return Err(locate_error!(integrity()));
        }
    }
    for episode in &update.historical_episodes {
        if !episode.is_valid()
            || episode.original_group_key()?.is_none()
            || episode.retained_in_checkpoint()
            || !update.revisions.iter().any(|revision| {
                revision.episode.id == episode.id && revision.previous_revision.as_ref() == Some(&episode.revision)
            })
        {
            return Err(locate_error!(integrity()));
        }
        match previous.get(&episode.id) {
            Some(current) if current != episode => return Err(locate_error!(DeliveryProblem::Conflict.error())),
            Some(_) => (),
            None => {
                previous.insert(episode.id.clone(), episode.clone());
            }
        }
    }
    let mut changed = BTreeSet::new();
    for revision in &update.revisions {
        if !revision.is_valid()
            || revision.controller_version != update.checkpoint.controller_version
            || !changed.insert(&revision.episode.id)
        {
            return Err(locate_error!(integrity()));
        }
        let prior = previous.get(&revision.episode.id);
        if prior.map(|episode| &episode.revision) != revision.previous_revision.as_ref() {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        validate_investigation_transition(prior, revision)?;
        if let Some(prior) = prior
            && (revision.episode.first != prior.first
                || revision.episode.scope != prior.scope
                || revision.episode.signal != prior.signal
                || !prior.accepts_source_read_transition(&revision.episode)
                || revision.episode.first_seen_at != prior.first_seen_at
                || ObservationBounds::new(&prior.last_seen_at, &revision.episode.last_seen_at).is_none()
                || (prior.lifecycle == DiagnosticLifecycle::Resolved
                    && (revision.episode.lifecycle != DiagnosticLifecycle::Resolved
                        || revision.episode.recovery != prior.recovery)))
        {
            return Err(locate_error!(integrity()));
        }
        if revision.episode.retained_in_checkpoint() {
            previous.insert(revision.episode.id.clone(), revision.episode.clone());
        } else {
            previous.remove(&revision.episode.id);
        }
    }
    let next: BTreeMap<_, _> =
        update.checkpoint.episodes.iter().map(|episode| (episode.id.clone(), episode.clone())).collect();
    if previous != next {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}

fn validate_investigation_transition(prior: Option<&DiagnosticEpisode>, revision: &DiagnosticRevision) -> Result<()> {
    let previous_key = prior.and_then(|episode| episode.investigation_event.as_ref());
    let changed = previous_key != revision.episode.investigation_event.as_ref();
    if changed != revision.investigation.is_some()
        || revision
            .investigation
            .as_ref()
            .is_some_and(|event| prior.is_none_or(|episode| !event.matches_episode(episode)))
    {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}

pub(in crate::outbox) fn checkpoint_references(
    checkpoint: &DiagnosticCheckpoint,
) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
    checkpoint.episodes.iter().flat_map(episode_references)
}

/// The same authenticated prior inventory applies to active checkpoints and reconciled terminal history.
pub(in crate::outbox) fn episode_references(
    episode: &DiagnosticEpisode,
) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
    [&episode.first, &episode.latest]
        .into_iter()
        .chain(episode.peak.iter())
        .chain(episode.signal.references())
        .chain(episode.recovery.as_ref().and_then(DiagnosticRecoveryProof::observation))
        .chain(episode.report.iter().flat_map(DiagnosticReport::references))
        .chain(episode.source_reads.iter().flat_map(|stage| {
            let answer = match &stage.state {
                SourceReadStageState::Answered { answer } => Some(answer.as_ref()),
                _ => None,
            };
            stage.focus.references().chain(answer.into_iter().flat_map(SourceReadAnswer::references))
        }))
}
pub(in crate::outbox) fn pin(tx: &Transaction<'_>, owner: &str, observation_id: &str) -> Result<()> {
    tx.execute("INSERT OR IGNORE INTO diagnostic_pins VALUES(?1,?2)", params![owner, observation_id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}
pub(in crate::outbox) fn charged_bytes(conn: &rusqlite::Connection) -> Result<u64> {
    let value: i64 = conn
        .query_row("SELECT (SELECT coalesce(sum(charged_bytes),0) FROM diagnostic_inputs)+(SELECT coalesce(sum(charged_bytes),0) FROM diagnostic_original_groups)", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    super::super::journal::bytes_from_sql(value)
}

pub(super) fn input_metadata_charge(
    parent: &str,
    source: &str,
    connection: &str,
    investigation: Option<&str>,
) -> Result<u64> {
    [parent.len(), source.len(), connection.len(), investigation.map_or(0, str::len)]
        .into_iter()
        .try_fold(super::super::CAPTURE_ACCOUNTING, |bytes, length| {
            bytes.checked_add(length as u64).ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))
        })
}
pub(in crate::outbox) fn is_pinned(conn: &rusqlite::Connection, observation_id: &str) -> Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM diagnostic_pins WHERE observation_id=?1)", [observation_id], |row| {
        row.get(0)
    })
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub(in crate::outbox) const SCHEMA: &str = "
CREATE TABLE diagnostic_inputs(observation_id TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,parent_json TEXT NOT NULL,source_json TEXT NOT NULL,connection TEXT NOT NULL,acknowledged INTEGER NOT NULL CHECK(acknowledged IN(0,1)),restored_json TEXT,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),restored_sha TEXT,evidence_only INTEGER NOT NULL DEFAULT 0 CHECK(evidence_only IN(0,1)),lineage_json TEXT,original_history_json TEXT);
CREATE TABLE diagnostic_heads(controller_key TEXT PRIMARY KEY,controller_version INTEGER NOT NULL,observation_id TEXT NOT NULL,checkpoint_json TEXT NOT NULL,capture_json TEXT NOT NULL);
CREATE TABLE diagnostic_original_groups(group_key TEXT PRIMARY KEY,observation_id TEXT NOT NULL,row_ordinal INTEGER NOT NULL CHECK(row_ordinal>=0),charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0));
CREATE TABLE diagnostic_episodes(controller_key TEXT NOT NULL,episode_id TEXT NOT NULL,revision TEXT NOT NULL,episode_json TEXT NOT NULL,PRIMARY KEY(controller_key,episode_id));
CREATE TABLE diagnostic_pins(owner TEXT NOT NULL,observation_id TEXT NOT NULL,PRIMARY KEY(owner,observation_id));
CREATE INDEX diagnostic_pin_capture ON diagnostic_pins(observation_id);
CREATE TABLE diagnostic_steps(observation_id TEXT PRIMARY KEY,input_id TEXT NOT NULL,controller_key TEXT NOT NULL,expected_head TEXT,step_id TEXT NOT NULL,update_json TEXT,update_digest TEXT NOT NULL,result_json TEXT,archived INTEGER NOT NULL DEFAULT 0 CHECK(archived IN(0,1)),UNIQUE(input_id,step_id));
";
