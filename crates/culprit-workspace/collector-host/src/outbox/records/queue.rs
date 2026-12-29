//! Queue metadata shares the canonical Ready transaction and the existing original-pin owner.
use super::{registration::*, *};
use crate::outbox::{
    repository as capture_journal,
    repository::selection::{self, Position},
};
use culprit_collector::synthesis_health::*;
use culprit_protocol::{DiagnosticCaptureRef, SnapshotStreams, TelemetryCollection, canonical_time};

fn integrity() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE synthesis_configuration(id INTEGER PRIMARY KEY CHECK(id=1),policy_key TEXT NOT NULL,registration_json TEXT NOT NULL,backfill_epoch INTEGER NOT NULL,backfill_sequence INTEGER NOT NULL);
CREATE TABLE synthesis_jobs(primary_id TEXT PRIMARY KEY,policy_key TEXT NOT NULL,primary_json TEXT NOT NULL,plan_json TEXT,queued_at TEXT NOT NULL);
CREATE TABLE synthesis_failure_watermark(id INTEGER PRIMARY KEY CHECK(id=1),total INTEGER NOT NULL CHECK(total>0),latest_json TEXT NOT NULL);
CREATE TABLE synthesis_processed(primary_id TEXT NOT NULL,policy_key TEXT NOT NULL,result_json TEXT NOT NULL,PRIMARY KEY(primary_id,policy_key));
CREATE INDEX synthesis_without_result ON synthesis_processed(policy_key) WHERE coalesce(json_extract(result_json,'$.outcome'),'') NOT IN ('committed','nothing-new');
";
/// By the rules of today: those that failed, and rows that nobody can read. Each turn asks for them, and almost all of the
/// others went well.
pub(in crate::outbox) const WITHOUT_RESULT_QUERY: &str = "SELECT result_json FROM synthesis_processed
     WHERE policy_key=(SELECT policy_key FROM synthesis_configuration WHERE id=1)
       AND coalesce(json_extract(result_json,'$.outcome'),'') NOT IN ('committed','nothing-new') LIMIT ?1";

#[derive(Clone)]
pub struct Job<P> {
    pub primary: DiagnosticCaptureRef,
    policy: String,
    pub plan: Option<P>,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case", deny_unknown_fields)]
enum Terminal {
    Committed {
        output: DiagnosticCaptureRef,
    },
    Failed {
        code: culprit_model::ErrorCode,
    },
    /// No reader needs an analysis of it.
    NothingNew,
}

pub fn registration(conn: &JournalRead<'_>) -> Result<Option<SynthesisRegistration>> {
    let encoded: Option<(String, String)> = conn
        .db()
        .query_row("SELECT policy_key,registration_json FROM synthesis_configuration WHERE id=1", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(failed_here!())?;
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

/// From now on the queue works by these rules. Returns whether it worked by others until now: then they take over what still
/// waits. A new version starts at any time, so somebody always waits.
pub fn install(tx: &CaptureTx<'_>, registration: &SynthesisRegistration) -> Result<bool> {
    let key = registration.key()?;
    let saved: Option<(String, String)> = tx
        .db()
        .query_row("SELECT policy_key,registration_json FROM synthesis_configuration WHERE id=1", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(failed_here!())?;
    let has_others = match saved {
        Some((before, _)) if before == key => return self::registration(tx).map(|_| false),
        Some((before, encoded)) => {
            remember_written(tx, &before)?;
            // Only the version that wrote it can surely read it.
            let previous = capture_journal::decode::<SynthesisRegistration>(&encoded).ok();
            if previous.is_some_and(|previous| registration.changes_only_roster(&previous)) {
                carry_committed_results(tx, &before, &key)?;
            }
            take_over(tx, &key)?;
            true
        }
        None => false,
    };
    tx.db().execute("INSERT INTO synthesis_configuration VALUES(1,?1,?2,0,0) ON CONFLICT(id) DO UPDATE SET policy_key=excluded.policy_key,registration_json=excluded.registration_json,backfill_epoch=0,backfill_sequence=0", params![key, capture_journal::encode(registration)?]).map_err(failed_here!())?;
    Ok(has_others)
}

/// The collector can end after an analysis is written and before the queue knows it. The rules that made it don't make it
/// again when they come back.
fn remember_written(tx: &CaptureTx<'_>, policy: &str) -> Result<()> {
    for id in pending_candidates(tx)? {
        if let Some(output) = outputs::written(tx, &id, policy)? {
            remember(tx, &id, policy, &Terminal::Committed { output })?;
        }
    }
    Ok(())
}

/// These rules make every analysis that waits, each once. The plans of the others go, with whatever only a plan held.
fn take_over(tx: &CaptureTx<'_>, policy: &str) -> Result<()> {
    for id in pending_candidates(tx)? {
        if is_processed(tx, &id, policy)? {
            discard(tx, &id)?;
        } else {
            capture_journal::unpin_owner(tx, &plan_owner(&id))?;
        }
    }
    tx.db().execute("UPDATE synthesis_jobs SET policy_key=?1,plan_json=NULL", [policy]).map_err(failed_here!())?;
    Ok(())
}

fn is_processed(conn: &JournalRead<'_>, id: &str, policy: &str) -> Result<bool> {
    conn.db()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM synthesis_processed WHERE primary_id=?1 AND policy_key=?2)",
            [id, policy],
            |row| row.get(0),
        )
        .map_err(failed_here!())
}

fn carry_committed_results(tx: &CaptureTx<'_>, previous: &str, replacement: &str) -> Result<()> {
    let committed: Vec<String> = {
        let mut query = tx
            .db()
            .prepare("SELECT primary_id,result_json FROM synthesis_processed WHERE policy_key=?1")
            .map_err(failed_here!())?;
        let mut rows = query.query([previous]).map_err(failed_here!())?;
        let mut committed = Vec::new();
        while let Some(row) = rows.next().map_err(failed_here!())? {
            let result: String = row.get(1).map_err(failed_here!())?;
            if let Terminal::Committed { output } = capture_journal::decode(&result)? {
                if !output.is_valid() {
                    return Err(locate_error!(integrity()));
                }
                committed.push(row.get(0).map_err(failed_here!())?);
            }
        }
        committed
    };
    // Roster changes allow a previously refused original to be tried again. A published analysis
    // already owns its immutable ID and content, so this policy inherits its completed receipt.
    let mut update = tx
        .db()
        .prepare("UPDATE OR REPLACE synthesis_processed SET policy_key=?1 WHERE primary_id=?2 AND policy_key=?3")
        .map_err(failed_here!())?;
    for primary in committed {
        update.execute(params![replacement, primary, previous]).map_err(failed_here!())?;
    }
    Ok(())
}

pub fn eligible(collection: TelemetryCollection<impl SnapshotStreams>) -> bool {
    !matches!(collection, TelemetryCollection::CollectorConnections | TelemetryCollection::DerivedDiagnosis)
        && collection.streams().iter().any(|stream| stream.delivery_required())
}

/// Holds the capture that waits for its analysis, and what that refers to.
pub const JOB_OWNER: &str = "synthesis:job:";
/// Holds what the plan of the analysis reads beside it. Other rules choose again.
pub const PLAN_OWNER: &str = "synthesis:plan:";
fn job_owner(id: &str) -> String {
    format!("{JOB_OWNER}{id}")
}
fn plan_owner(id: &str) -> String {
    format!("{PLAN_OWNER}{id}")
}
/// Nobody waits for this analysis any more.
fn unpin(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    capture_journal::unpin_owner(tx, &job_owner(id))?;
    capture_journal::unpin_owner(tx, &plan_owner(id))
}
pub fn enroll(tx: &CaptureTx<'_>, policy: &str, original: &DiagnosticCaptureRef) -> Result<()> {
    if !original.is_valid() {
        return Err(locate_error!(integrity()));
    }
    let id = &original.capture.observation_id;
    if is_processed(tx, id, policy)? {
        return Ok(());
    }
    let existing: Option<(String, String)> = tx
        .db()
        .query_row("SELECT policy_key,primary_json FROM synthesis_jobs WHERE primary_id=?1", [id], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(failed_here!())?;
    if let Some((before_policy, before)) = existing {
        if before_policy != policy || capture_journal::decode::<DiagnosticCaptureRef>(&before)? != *original {
            return Err(locate_error!(integrity()));
        }
        return Ok(());
    }
    tx.db()
        .execute(
            "INSERT INTO synthesis_jobs VALUES(?1,?2,?3,NULL,?4)",
            params![
                id,
                policy,
                capture_journal::encode(original)?,
                canonical_time(&culprit_collector::clock::now().to_rfc3339())?
            ],
        )
        .map_err(failed_here!())?;
    // The archive can have this capture before the analysis reads it. What it refers to stays until then.
    capture_journal::pins::share(tx, &capture_journal::pins::derived_owner(id), &job_owner(id))?;
    capture_journal::pin(tx, &job_owner(id), id)
}

/// Old retained originals are visited in bounded sequence pages, not an unbounded history scan.
/// New Ready transactions enroll independently, so advancing this cursor cannot hide newly committed work.
pub fn backfill<D: SnapshotStreams + serde::de::DeserializeOwned>(
    tx: &CaptureTx<'_>,
    expected: &SynthesisRegistration,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    check()?;
    if registration(tx)?.as_ref() != Some(expected) {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    let after = tx
        .db()
        .query_row("SELECT backfill_epoch,backfill_sequence FROM synthesis_configuration WHERE id=1", [], |row| {
            Ok(Position { epoch: row.get(0)?, sequence: row.get(1)? })
        })
        .map_err(failed_here!())?;
    let policy = expected.key()?;
    let mut last = None;
    selection::visit_ready_after::<D>(tx, after, SYNTHESIS_BACKFILL_PAGE, |entry| {
        check()?;
        if eligible(entry.collection) {
            enroll(tx, &policy, &entry.original)?;
        }
        last = Some(entry.position);
        Ok(())
    })?;
    if let Some(position) = last {
        check()?;
        tx.db()
            .execute(
                "UPDATE synthesis_configuration SET backfill_epoch=?1,backfill_sequence=?2 WHERE id=1",
                params![position.epoch, position.sequence],
            )
            .map_err(failed_here!())?;
    }
    Ok(())
}

fn pending_candidates(conn: &JournalRead<'_>) -> Result<Vec<String>> {
    let mut query =
        conn.db().prepare("SELECT primary_id FROM synthesis_jobs ORDER BY rowid").map_err(failed_here!())?;
    query
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed_here!())
}

fn primary_receipt(id: &str, encoded: &str) -> Result<DiagnosticCaptureRef> {
    let primary: DiagnosticCaptureRef = capture_journal::decode(encoded)?;
    if !primary.is_valid() || primary.capture.observation_id != id {
        return Err(locate_error!(integrity()));
    }
    Ok(primary)
}

/// The oldest one that isn't `resting`.
pub fn next<P>(
    tx: &CaptureTx<'_>,
    expected: &SynthesisRegistration,
    resting: &[String],
    decode_plan: fn(&str) -> Result<P>,
) -> Result<Option<Job<P>>> {
    let mut candidates = pending_candidates(tx)?;
    candidates.retain(|id| !resting.contains(id));
    let Some(id) = selection::oldest_candidate(tx, &candidates)? else { return Ok(None) };
    let (policy, encoded, plan): (String, String, Option<String>) = tx
        .db()
        .query_row("SELECT policy_key,primary_json,plan_json FROM synthesis_jobs WHERE primary_id=?1", [&id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .map_err(failed_here!())?;
    if policy != expected.key()? {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    let primary = primary_receipt(&id, &encoded)?;
    let plan = plan.map(|value| decode_plan(&value)).transpose()?;
    Ok(Some(Job { primary, policy, plan }))
}

pub fn store_plan<P>(tx: &CaptureTx<'_>, job: &Job<P>, encoded: &str, context: &[DiagnosticCaptureRef]) -> Result<()> {
    if encoded.len() > MAX_SYNTHESIS_PLAN_BYTES || context.len() > MAX_SYNTHESIS_CONTEXT_CAPTURES {
        return Err(locate_error!(integrity()));
    }
    for capture in context {
        capture_journal::pin(tx, &plan_owner(&job.primary.capture.observation_id), &capture.capture.observation_id)?;
    }
    let changed = tx.db().execute("UPDATE synthesis_jobs SET plan_json=?1 WHERE primary_id=?2 AND policy_key=?3 AND primary_json=?4 AND plan_json IS NULL", params![encoded,job.primary.capture.observation_id,job.policy,capture_journal::encode(&job.primary)?]).map_err(failed_here!())?;
    if changed != 1 {
        return Err(locate_error!(integrity()));
    }
    Ok(())
}

pub fn complete<P>(tx: &CaptureTx<'_>, job: &Job<P>, output: &DiagnosticCaptureRef) -> Result<()> {
    finish(tx, job, &Terminal::Committed { output: output.clone() })
}
pub fn failed<P>(tx: &CaptureTx<'_>, job: &Job<P>, code: culprit_model::ErrorCode) -> Result<()> {
    finish(tx, job, &Terminal::Failed { code })
}
pub fn nothing_new<P>(tx: &CaptureTx<'_>, job: &Job<P>) -> Result<()> {
    finish(tx, job, &Terminal::NothingNew)
}
/// What these rules made of the capture.
fn remember(tx: &CaptureTx<'_>, id: &str, policy: &str, terminal: &Terminal) -> Result<()> {
    let statement = "INSERT INTO synthesis_processed VALUES(?1,?2,?3)
        ON CONFLICT(primary_id,policy_key) DO UPDATE SET result_json=excluded.result_json";
    tx.db().execute(statement, params![id, policy, capture_journal::encode(terminal)?]).map_err(failed_here!())?;
    Ok(())
}
fn finish<P>(tx: &CaptureTx<'_>, job: &Job<P>, terminal: &Terminal) -> Result<()> {
    let changed = tx
        .db()
        .execute(
            "DELETE FROM synthesis_jobs WHERE primary_id=?1 AND policy_key=?2 AND primary_json=?3",
            params![job.primary.capture.observation_id, job.policy, capture_journal::encode(&job.primary)?],
        )
        .map_err(failed_here!())?;
    if changed != 1 {
        return Err(locate_error!(integrity()));
    }
    remember(tx, &job.primary.capture.observation_id, &job.policy, terminal)?;
    if let Terminal::Failed { code } = terminal {
        record_failure(tx, &job.primary, *code)?;
    }
    unpin(tx, &job.primary.capture.observation_id)
}

pub fn pending(conn: &JournalRead<'_>, primary_id: &str) -> Result<bool> {
    conn.db()
        .query_row("SELECT EXISTS(SELECT 1 FROM synthesis_jobs WHERE primary_id=?1)", [primary_id], |row| row.get(0))
        .map_err(failed_here!())
}

/// The captures whose analyses haven't chosen yet what they read.
pub(super) fn undecided(conn: &JournalRead<'_>) -> Result<Vec<String>> {
    let mut query = conn
        .db()
        .prepare_cached("SELECT primary_id FROM synthesis_jobs WHERE plan_json IS NULL")
        .map_err(failed_here!())?;
    query
        .query_map([], |row| row.get(0))
        .map_err(failed_here!())?
        .collect::<rusqlite::Result<_>>()
        .map_err(failed_here!())
}

/// The analysis of a discarded capture is never made.
pub fn discard(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    tx.db().execute("DELETE FROM synthesis_jobs WHERE primary_id=?1", [id]).map_err(failed_here!())?;
    unpin(tx, id)
}

pub fn before_remove(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    if pending(tx, id)? {
        return Err(locate_error!(integrity()));
    }
    tx.db().execute("DELETE FROM synthesis_processed WHERE primary_id=?1", [id]).map_err(failed_here!())?;
    heads::remove(tx, id)
}

pub(super) const CHARGES: &[Charge] = &[
    Charge {
        name: "synthesis_configuration",
        table: "synthesis_configuration",
        bytes: "octet_length($.policy_key)+octet_length($.registration_json)+64",
    },
    Charge {
        name: "synthesis_failure_watermark",
        table: "synthesis_failure_watermark",
        bytes: "octet_length($.latest_json)+72",
    },
    Charge {
        name: "synthesis_jobs",
        table: "synthesis_jobs",
        bytes: "octet_length($.primary_id)+octet_length($.policy_key)+octet_length($.primary_json)
            +coalesce(octet_length($.plan_json),0)+128",
    },
    Charge {
        name: "synthesis_processed",
        table: "synthesis_processed",
        bytes: "octet_length($.primary_id)+octet_length($.policy_key)+octet_length($.result_json)+96",
    },
];

pub fn backlog(conn: &JournalRead<'_>, limit: u32, check: &dyn Fn() -> Result<()>) -> Result<SynthesisBacklog> {
    check()?;
    let candidates = pending_candidates(conn)?;
    let pending = u32::try_from(candidates.len()).map_err(|_| locate_error!(integrity()))?;
    let oldest_pending = selection::oldest_candidate(conn, &candidates)?
        .map(|id| {
            let (encoded, queued_at): (String, String) = conn
                .db()
                .query_row("SELECT primary_json,queued_at FROM synthesis_jobs WHERE primary_id=?1", [&id], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .map_err(failed_here!())?;
            let primary = primary_receipt(&id, &encoded)?;
            if canonical_time(&queued_at)? != queued_at {
                return Err(locate_error!(integrity()));
            }
            Ok(SynthesisQueuedCapture { primary, queued_at })
        })
        .transpose()?;
    // Each capture has at most one result by the rules of today. What earlier ones made of it says nothing about these.
    let mut query = conn.db().prepare_cached(WITHOUT_RESULT_QUERY).map_err(failed_here!())?;
    let mut rows = query.query([i64::from(limit) + 1]).map_err(failed_here!())?;
    let mut failed = 0_u32;
    while let Some(row) = rows.next().map_err(failed_here!())? {
        check()?;
        let encoded: String = row.get(0).map_err(failed_here!())?;
        let Terminal::Failed { .. } = capture_journal::decode(&encoded)? else {
            return Err(locate_error!(integrity()));
        };
        failed = failed.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
        if failed > limit {
            return Err(locate_error!(integrity()));
        }
    }
    let failure_watermark = failure_watermark(conn)?;
    if failure_watermark.total < u64::from(failed) {
        return Err(locate_error!(integrity()));
    }
    Ok(SynthesisBacklog { pending, failed, oldest_pending, failure_watermark })
}

fn failure_watermark(conn: &JournalRead<'_>) -> Result<SynthesisFailureWatermark> {
    let row: Option<(i64, String)> = conn
        .db()
        .query_row("SELECT total,latest_json FROM synthesis_failure_watermark WHERE id=1", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(failed_here!())?;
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
fn record_failure(tx: &CaptureTx<'_>, primary: &DiagnosticCaptureRef, code: culprit_model::ErrorCode) -> Result<()> {
    let previous = failure_watermark(tx)?;
    let total = previous
        .total
        .checked_add(1)
        .and_then(|total| i64::try_from(total).ok())
        .ok_or_else(|| locate_error!(problem(OutboxProblem::Capacity)))?;
    let failure = SynthesisFailure {
        primary: primary.clone(),
        code,
        failed_at: canonical_time(&culprit_collector::clock::now().to_rfc3339())?,
    };
    tx.db().execute("INSERT INTO synthesis_failure_watermark VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET total=excluded.total,latest_json=excluded.latest_json",params![total,capture_journal::encode(&failure)?]).map_err(failed_here!())?;
    Ok(())
}

#[cfg(test)]
mod tests;
