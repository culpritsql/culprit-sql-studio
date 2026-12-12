//! Queue metadata shares the canonical Ready transaction and the existing original-pin owner.
use super::*;
use crate::failure::journal_failure;
use crate::outbox::repository::selection::{self, Position};
use culprit_model::locate_error;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

pub(crate) const SCHEMA: &str = "
CREATE TABLE synthesis_configuration(id INTEGER PRIMARY KEY CHECK(id=1),policy_key TEXT NOT NULL,registration_json TEXT NOT NULL,backfill_epoch INTEGER NOT NULL,backfill_sequence INTEGER NOT NULL);
CREATE TABLE synthesis_jobs(primary_id TEXT PRIMARY KEY,policy_key TEXT NOT NULL,primary_json TEXT NOT NULL,plan_json TEXT,queued_at TEXT NOT NULL);
CREATE TABLE synthesis_failure_watermark(id INTEGER PRIMARY KEY CHECK(id=1),total INTEGER NOT NULL CHECK(total>0),latest_json TEXT NOT NULL);
CREATE TABLE synthesis_processed(primary_id TEXT PRIMARY KEY,policy_key TEXT NOT NULL,result_json TEXT NOT NULL);
CREATE TABLE synthesis_context_heads(head_key TEXT PRIMARY KEY,scope_key TEXT NOT NULL,family_key TEXT NOT NULL,observation_id TEXT NOT NULL,capture_json TEXT NOT NULL,source_json TEXT NOT NULL,collected_from TEXT NOT NULL,collected_until TEXT NOT NULL,epoch INTEGER NOT NULL,sequence INTEGER NOT NULL);
CREATE INDEX synthesis_head_scope ON synthesis_context_heads(scope_key,family_key,epoch DESC,sequence DESC);
";

#[derive(Clone)]
pub(super) struct Job {
    pub primary: DiagnosticCaptureRef,
    pub policy: String,
    pub plan: Option<ContextPlan>,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
enum Terminal {
    Committed { output: DiagnosticCaptureRef },
    Failed { code: culprit_model::ErrorCode },
}

pub(super) fn registration(conn: &Connection) -> Result<Option<SynthesisRegistration>> {
    let encoded: Option<(String, String)> = conn
        .query_row("SELECT policy_key,registration_json FROM synthesis_configuration WHERE id=1", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    encoded
        .map(|(key, value)| {
            let value: SynthesisRegistration = capture_journal::decode(&value)?;
            if value.key()? != key {
                return Err(locate_error!(integrity()));
            }
            Ok(value)
        })
        .transpose()
}

pub(super) fn install(tx: &Transaction<'_>, registration: &SynthesisRegistration) -> Result<()> {
    registration.validate()?;
    let key = registration.key()?;
    if let Some(previous) = self::registration(tx)? {
        if previous == *registration {
            return Ok(());
        }
        if pending_count(tx)? != 0 {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        if registration.changes_only_roster(&previous) {
            carry_committed_results(tx, &previous.key()?, &key)?;
        }
    }
    tx.execute("INSERT INTO synthesis_configuration VALUES(1,?1,?2,0,0) ON CONFLICT(id) DO UPDATE SET policy_key=excluded.policy_key,registration_json=excluded.registration_json,backfill_epoch=0,backfill_sequence=0", params![key, capture_journal::encode(registration)?]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    enforce_metadata_bound(tx)
}

fn carry_committed_results(tx: &Transaction<'_>, previous: &str, replacement: &str) -> Result<()> {
    let committed: Vec<String> = {
        let mut query = tx
            .prepare("SELECT primary_id,result_json FROM synthesis_processed WHERE policy_key=?1")
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut rows = query
            .query([previous])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let mut committed = Vec::new();
        while let Some(row) =
            rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
        {
            let result: String =
                row.get(1).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            if let Terminal::Committed { output } = capture_journal::decode(&result)? {
                if !output.is_valid() {
                    return Err(locate_error!(integrity()));
                }
                committed.push(
                    row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
                );
            }
        }
        committed
    };
    // Roster changes allow a previously refused original to be tried again. A published analysis
    // already owns its immutable ID and content, so this policy inherits its completed receipt.
    let mut update = tx
        .prepare("UPDATE synthesis_processed SET policy_key=?1 WHERE primary_id=?2 AND policy_key=?3")
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    for primary in committed {
        update
            .execute(params![replacement, primary, previous])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    }
    Ok(())
}

pub(super) fn pending_count(conn: &Connection) -> Result<u32> {
    conn.query_row("SELECT count(*) FROM synthesis_jobs", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))
}

pub(super) fn eligible(collection: TelemetryCollection) -> bool {
    collection != TelemetryCollection::CollectorConnections
        && collection != TelemetryCollection::DerivedDiagnosis
        && collection.streams().iter().any(|stream| stream.delivery_required())
}

pub(crate) fn reserve_allowance(
    conn: &Connection,
    request: &CollectionRequest,
    count: u32,
    used: u64,
    charge: u64,
    limits: &OutboxLimits,
) -> Result<()> {
    if registration(conn)?.is_none()
        || matches!(
            request.collection(),
            TelemetryCollection::DerivedDiagnosis | TelemetryCollection::CollectorConnections
        )
    {
        return Ok(());
    }
    // Every admitted input leaves one real output reservation and its canonical artifact allowance free.
    let headroom = MAX_DERIVED_OUTPUT_BYTES as u64 + CAPTURE_ALLOWANCE + MAX_REQUEST_BYTES as u64;
    if count.checked_add(2).is_none_or(|count| count > limits.max_captures)
        || used
            .checked_add(charge)
            .and_then(|bytes| bytes.checked_add(headroom))
            .is_none_or(|bytes| bytes > limits.max_bytes)
        || eligible(request.collection()) && pending_count(conn)? >= MAX_PENDING_SYNTHESIS_JOBS
        || charged_bytes(conn)?
            .checked_add(MAX_SYNTHESIS_PLAN_BYTES as u64)
            .is_none_or(|bytes| bytes > MAX_SYNTHESIS_METADATA_BYTES)
    {
        return Err(locate_error!(problem(OutboxProblem::Capacity)));
    }
    Ok(())
}

fn pin_owner(id: &str) -> String {
    format!("synthesis:job:{id}")
}
pub(super) fn pin(tx: &Transaction<'_>, primary_id: &str, original_id: &str) -> Result<()> {
    capture_journal::pin(tx, &pin_owner(primary_id), original_id)
}
fn enroll(tx: &Transaction<'_>, policy: &str, original: &DiagnosticCaptureRef) -> Result<()> {
    if !original.is_valid() {
        return Err(locate_error!(integrity()));
    }
    let id = &original.capture.observation_id;
    let terminal: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM synthesis_processed WHERE primary_id=?1 AND policy_key=?2)",
            params![id, policy],
            |row| row.get(0),
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if terminal {
        return Ok(());
    }
    let existing: Option<(String, String)> = tx
        .query_row("SELECT policy_key,primary_json FROM synthesis_jobs WHERE primary_id=?1", [id], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if let Some((before_policy, before)) = existing {
        if before_policy != policy || capture_journal::decode::<DiagnosticCaptureRef>(&before)? != *original {
            return Err(locate_error!(integrity()));
        }
        return Ok(());
    }
    if pending_count(tx)? >= MAX_PENDING_SYNTHESIS_JOBS {
        return Err(locate_error!(problem(OutboxProblem::Capacity)));
    }
    tx.execute(
        "INSERT INTO synthesis_jobs VALUES(?1,?2,?3,NULL,?4)",
        params![id, policy, capture_journal::encode(original)?, canonical_time(&chrono::Utc::now().to_rfc3339())?],
    )
    .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    pin(tx, id, id)
}

pub(crate) fn committed(
    tx: &Transaction<'_>,
    capture: &capture_journal::Capture,
    validated: &crate::outbox::artifacts::ValidatedCapture,
) -> Result<()> {
    let Some(registration) = registration(tx)? else { return Ok(()) };
    if !eligible(capture.request.collection()) {
        return Ok(());
    }
    let source = validated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let original = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    enroll(tx, &registration.key()?, &original)?;
    catalog::retain(
        tx,
        &original,
        source,
        &validated.manifest.started_at,
        validated.manifest.finished_at.as_deref().ok_or_else(|| locate_error!(integrity()))?,
    )?;
    points::retain(
        tx,
        &original,
        source,
        &validated.manifest.started_at,
        validated.manifest.finished_at.as_deref().ok_or_else(|| locate_error!(integrity()))?,
    )?;
    enforce_metadata_bound(tx)
}

/// Old retained originals are visited in bounded sequence pages, not an unbounded history scan.
/// New Ready transactions enroll independently, so advancing this cursor cannot hide newly committed work.
pub(super) fn backfill(
    tx: &Transaction<'_>,
    expected: &SynthesisRegistration,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    check()?;
    if registration(tx)?.as_ref() != Some(expected) {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    let pending = pending_count(tx)?;
    let available = MAX_PENDING_SYNTHESIS_JOBS.saturating_sub(pending).min(SYNTHESIS_BACKFILL_PAGE);
    if available == 0
        || pending > 0
            && charged_bytes(tx)?
                .checked_add(MAX_SYNTHESIS_PLAN_BYTES as u64)
                .is_none_or(|bytes| bytes > MAX_SYNTHESIS_METADATA_BYTES)
    {
        return Ok(());
    }
    let after = tx
        .query_row("SELECT backfill_epoch,backfill_sequence FROM synthesis_configuration WHERE id=1", [], |row| {
            Ok(Position { epoch: row.get(0)?, sequence: row.get(1)? })
        })
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    let policy = expected.key()?;
    let mut last = None;
    selection::visit_ready_after(tx, after, available, |entry| {
        check()?;
        if eligible(entry.collection) {
            enroll(tx, &policy, &entry.original)?;
        }
        last = Some(entry.position);
        Ok(())
    })?;
    if let Some(position) = last {
        check()?;
        tx.execute(
            "UPDATE synthesis_configuration SET backfill_epoch=?1,backfill_sequence=?2 WHERE id=1",
            params![position.epoch, position.sequence],
        )
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    }
    enforce_metadata_bound(tx)
}

fn pending_candidates(conn: &Connection) -> Result<Vec<String>> {
    let mut query = conn
        .prepare("SELECT primary_id FROM synthesis_jobs ORDER BY rowid LIMIT ?1")
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    let ids = query
        .query_map([MAX_PENDING_SYNTHESIS_JOBS + 1], |row| row.get::<_, String>(0))
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    if ids.len() > MAX_PENDING_SYNTHESIS_JOBS as usize {
        return Err(locate_error!(integrity()));
    }
    Ok(ids)
}

fn primary_receipt(id: &str, encoded: &str) -> Result<DiagnosticCaptureRef> {
    let primary: DiagnosticCaptureRef = capture_journal::decode(encoded)?;
    if !primary.is_valid() || primary.capture.observation_id != id {
        return Err(locate_error!(integrity()));
    }
    Ok(primary)
}

pub(super) fn next(tx: &Transaction<'_>, expected: &SynthesisRegistration) -> Result<Option<Job>> {
    let Some(id) = selection::oldest_candidate(tx, &pending_candidates(tx)?)? else { return Ok(None) };
    let (policy, encoded, plan): (String, String, Option<String>) = tx
        .query_row("SELECT policy_key,primary_json,plan_json FROM synthesis_jobs WHERE primary_id=?1", [&id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
    if policy != expected.key()? {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    let primary = primary_receipt(&id, &encoded)?;
    let plan = plan.map(|value| decode_plan(&value)).transpose()?;
    Ok(Some(Job { primary, policy, plan }))
}

pub(super) fn store_plan(tx: &Transaction<'_>, job: &Job, plan: &ContextPlan) -> Result<()> {
    let encoded = encode_plan(plan)?;
    for capture in &plan.context {
        pin(tx, &job.primary.capture.observation_id, &capture.capture.observation_id)?;
    }
    let changed = tx.execute("UPDATE synthesis_jobs SET plan_json=?1 WHERE primary_id=?2 AND policy_key=?3 AND primary_json=?4 AND plan_json IS NULL", params![encoded,job.primary.capture.observation_id,job.policy,capture_journal::encode(&job.primary)?]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if changed != 1 {
        return Err(locate_error!(integrity()));
    }
    enforce_metadata_bound(tx)
}

pub(super) fn complete(tx: &Transaction<'_>, job: &Job, output: &DiagnosticCaptureRef) -> Result<()> {
    finish(tx, job, &Terminal::Committed { output: output.clone() })
}
pub(super) fn failed(tx: &Transaction<'_>, job: &Job, code: culprit_model::ErrorCode) -> Result<()> {
    finish(tx, job, &Terminal::Failed { code })
}
fn finish(tx: &Transaction<'_>, job: &Job, terminal: &Terminal) -> Result<()> {
    let changed = tx
        .execute(
            "DELETE FROM synthesis_jobs WHERE primary_id=?1 AND policy_key=?2 AND primary_json=?3",
            params![job.primary.capture.observation_id, job.policy, capture_journal::encode(&job.primary)?],
        )
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if changed != 1 {
        return Err(locate_error!(integrity()));
    }
    tx.execute("INSERT INTO synthesis_processed VALUES(?1,?2,?3) ON CONFLICT(primary_id) DO UPDATE SET policy_key=excluded.policy_key,result_json=excluded.result_json", params![job.primary.capture.observation_id,job.policy,capture_journal::encode(terminal)?]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    if let Terminal::Failed { code } = terminal {
        record_failure(tx, &job.primary, *code)?;
    }
    capture_journal::unpin_owner(tx, &pin_owner(&job.primary.capture.observation_id))?;
    enforce_metadata_bound(tx)
}

pub(crate) fn pending(conn: &Connection, primary_id: &str) -> Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM synthesis_jobs WHERE primary_id=?1)", [primary_id], |row| row.get(0))
        .map_err(|error| journal_failure(locate_error!(storage()), &error))
}

pub(crate) fn before_remove(tx: &Transaction<'_>, id: &str) -> Result<()> {
    if pending(tx, id)? {
        return Err(locate_error!(integrity()));
    }
    tx.execute("DELETE FROM synthesis_processed WHERE primary_id=?1", [id])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    heads::remove(tx, id)
}

pub(crate) fn charged_bytes(conn: &Connection) -> Result<u64> {
    let bytes: i64 = conn.query_row("SELECT (SELECT coalesce(sum(length(CAST(policy_key AS BLOB))+length(CAST(registration_json AS BLOB))+64),0) FROM synthesis_configuration)+(SELECT coalesce(sum(length(CAST(latest_json AS BLOB))+72),0) FROM synthesis_failure_watermark)+(SELECT coalesce(sum(length(CAST(primary_id AS BLOB))+length(CAST(policy_key AS BLOB))+length(CAST(primary_json AS BLOB))+length(CAST(coalesce(plan_json,'') AS BLOB))+128),0) FROM synthesis_jobs)+(SELECT coalesce(sum(length(CAST(primary_id AS BLOB))+length(CAST(policy_key AS BLOB))+length(CAST(result_json AS BLOB))+96),0) FROM synthesis_processed)+(SELECT coalesce(sum(length(CAST(head_key AS BLOB))+length(CAST(scope_key AS BLOB))+length(CAST(family_key AS BLOB))+length(CAST(observation_id AS BLOB))+length(CAST(capture_json AS BLOB))+length(CAST(source_json AS BLOB))+length(CAST(collected_from AS BLOB))+length(CAST(collected_until AS BLOB))+128),0) FROM synthesis_context_heads)",[],|row|row.get(0)).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    capture_journal::bytes_from_sql(bytes)
}
pub(super) fn enforce_metadata_bound(conn: &Connection) -> Result<()> {
    if charged_bytes(conn)? > MAX_SYNTHESIS_METADATA_BYTES {
        return Err(locate_error!(problem(OutboxProblem::Capacity)));
    }
    Ok(())
}

pub(super) fn retain_verified(tx: &Transaction<'_>, capture: &SynthesisCapture) -> Result<()> {
    catalog::retain(tx, capture.original(), capture.source(), capture.collected_from(), capture.collected_until())?;
    points::retain(tx, capture.original(), capture.source(), capture.collected_from(), capture.collected_until())?;
    enforce_metadata_bound(tx)
}

pub(super) fn backlog(conn: &Transaction<'_>, limit: u32, check: &dyn Fn() -> Result<()>) -> Result<SynthesisBacklog> {
    check()?;
    let candidates = pending_candidates(conn)?;
    let pending = u32::try_from(candidates.len()).map_err(|_| locate_error!(integrity()))?;
    let oldest_pending = selection::oldest_candidate(conn, &candidates)?
        .map(|id| {
            let (encoded, queued_at): (String, String) = conn
                .query_row("SELECT primary_json,queued_at FROM synthesis_jobs WHERE primary_id=?1", [&id], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .map_err(|error| journal_failure(locate_error!(storage()), &error))?;
            let primary = primary_receipt(&id, &encoded)?;
            if canonical_time(&queued_at)? != queued_at {
                return Err(locate_error!(integrity()));
            }
            Ok(SynthesisQueuedCapture { primary, queued_at })
        })
        .transpose()?;
    let mut query = conn
        .prepare("SELECT result_json FROM synthesis_processed LIMIT ?1")
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut rows = query
        .query([i64::from(limit) + 1])
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let mut seen = 0_u32;
    let mut failed = 0_u32;
    while let Some(row) =
        rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
    {
        check()?;
        seen = seen.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
        if seen > limit {
            return Err(locate_error!(integrity()));
        }
        let encoded: String =
            row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let terminal: Terminal = capture_journal::decode(&encoded)?;
        match terminal {
            Terminal::Committed { output } if output.is_valid() => (),
            Terminal::Committed { .. } => return Err(locate_error!(integrity())),
            Terminal::Failed { .. } => failed += 1,
        }
    }
    let failure_watermark = failure_watermark(conn)?;
    if failure_watermark.total < u64::from(failed) {
        return Err(locate_error!(integrity()));
    }
    Ok(SynthesisBacklog { pending, failed, oldest_pending, failure_watermark })
}

fn failure_watermark(conn: &Connection) -> Result<SynthesisFailureWatermark> {
    let row: Option<(i64, String)> = conn
        .query_row("SELECT total,latest_json FROM synthesis_failure_watermark WHERE id=1", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    let Some((total, encoded)) = row else { return Ok(SynthesisFailureWatermark::default()) };
    let watermark = SynthesisFailureWatermark {
        total: u64::try_from(total).map_err(|_| locate_error!(integrity()))?,
        latest: Some(capture_journal::decode(&encoded)?),
    };
    if !watermark.is_valid() {
        return Err(locate_error!(integrity()));
    }
    Ok(watermark)
}
fn record_failure(tx: &Transaction<'_>, primary: &DiagnosticCaptureRef, code: culprit_model::ErrorCode) -> Result<()> {
    let previous = failure_watermark(tx)?;
    let total = previous
        .total
        .checked_add(1)
        .and_then(|total| i64::try_from(total).ok())
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))?;
    let failure = SynthesisFailure {
        primary: primary.clone(),
        code,
        failed_at: canonical_time(&chrono::Utc::now().to_rfc3339())?,
    };
    tx.execute("INSERT INTO synthesis_failure_watermark VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET total=excluded.total,latest_json=excluded.latest_json",params![total,capture_journal::encode(&failure)?]).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}
