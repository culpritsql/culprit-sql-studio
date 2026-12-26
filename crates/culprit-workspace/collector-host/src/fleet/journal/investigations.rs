//! One unfinished intent per episode; completed execution-target stages retain bounded replay receipts.
use super::*;
use crate::failure::journal_failure;
use crate::fleet::admission_state::{
    FocusMutation, FocusState, FocusStatus, MAX_FOCUSED_JOBS, ScheduleClock, ScheduleUpdate,
};
use culprit_model::{error_detail::DeliveryProblem, locate_error, valid_digest};
use culprit_protocol::{
    DiagnosticCaptureRef, MAX_DIAGNOSTIC_EPISODES, SourceWorkState, collector_fleet::DiagnosticAnalysisIssue,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_INTENT_BYTES: usize = 256 * 1024;
pub(super) const MAX_INTENTS_BYTES: usize = 16 * 1024 * 1024;
// Preserve the existing aggregate metadata quota independently of the number of implemented questions.
pub(super) const MAX_RECEIPTS: usize = 8192;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FocusedReceipt {
    pub key: String,
    pub episode_id: String,
    pub episode_stage_key: String,
    pub settlement: FocusedSettlement,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum FocusedSettlement {
    Completed { result: DiagnosticCaptureRef },
    Cancelled { reason: DiagnosticAnalysisIssue },
}
impl FocusedReceipt {
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.key)
            && valid_digest(&self.episode_id)
            && valid_digest(&self.episode_stage_key)
            && match &self.settlement {
                FocusedSettlement::Completed { result } => result.is_valid(),
                FocusedSettlement::Cancelled { .. } => true,
            }
    }
}
pub enum FocusedStage {
    Outstanding,
    Completed,
    Cancelled {
        key: String,
        /// Whether the same question may be: the server refused it, or its try broke a rule.
        may_be_asked_again: bool,
    },
}

struct StoredReceipt {
    key: String,
    episode: String,
    stage: String,
    json: String,
}
impl StoredReceipt {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self { key: row.get(0)?, episode: row.get(1)?, stage: row.get(2)?, json: row.get(3)? })
    }
    fn decode(self) -> Result<FocusedReceipt> {
        let receipt = decode_receipt(&self.json)?;
        if receipt.key != self.key || receipt.episode_id != self.episode || receipt.episode_stage_key != self.stage {
            return Err(locate_error!(state_failed()));
        }
        Ok(receipt)
    }
}

impl<D: ScheduleDomain> ScheduleJournal<D> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub async fn focused_receipt(&self, stage: &str) -> Result<Option<FocusedReceipt>> {
        self.files
            .run(|| {
                let stage = stage.to_owned();
                move |files| receipt(&files.connection, &stage)
            })
            .await
    }
    pub async fn focused_intents(&self) -> Result<Vec<D::Intent>> {
        self.files.run(|| |files| files.focused_intents()).await
    }
    pub async fn focused_intent(&self, key: &str) -> Result<Option<D::Intent>> {
        self.files
            .run(|| {
                let key = key.to_owned();
                move |files| intent::<D>(&files.connection, &key)
            })
            .await
    }
    pub async fn focused_stage(&self, stage: &str) -> Result<Option<FocusedStage>> {
        self.files
            .run(|| {
                let stage = stage.to_owned();
                move |files| files.focused_stage(&stage)
            })
            .await
    }
    pub async fn focused_receipt_episode_ids(&self) -> Result<BTreeSet<String>> {
        self.files
            .run(|| {
                |files| {
                    let mut episodes = BTreeSet::new();
                    for receipt in receipts::<D>(&files.connection)? {
                        episodes.insert(receipt.episode_id);
                    }
                    Ok(episodes)
                }
            })
            .await
    }
    pub async fn enqueue_focused(&self, intent: D::Intent, state: ScheduleUpdate) -> Result<ScheduleClock> {
        self.files.run(|| move |files| files.enqueue_focused(intent, state)).await
    }
    /// The host authenticates exact result consumption first, then releases queued parent ownership after this
    /// transaction. A lost acknowledgement leaves a safe pin for complete startup reconciliation.
    pub async fn retire_focused(&self, state: ScheduleUpdate) -> Result<ScheduleClock> {
        self.files.run(|| move |files| files.settle_focused(state, None)).await
    }
    pub async fn cancel_focused(
        &self,
        state: ScheduleUpdate,
        reason: DiagnosticAnalysisIssue,
    ) -> Result<ScheduleClock> {
        self.files.run(|| move |files| files.settle_focused(state, Some(reason))).await
    }
    /// This is a complete current working-set reconciliation, never a native latest-N or partial-source inventory.
    pub async fn prune_focused_receipts(&self, retained: &BTreeSet<String>) -> Result<()> {
        if retained.len() > MAX_DIAGNOSTIC_EPISODES || retained.iter().any(|id| !valid_digest(id)) {
            return Err(locate_error!(capacity()));
        }
        self.files
            .run(|| {
                let retained = retained.clone();
                move |files| files.prune_focused_receipts(&retained)
            })
            .await
    }
}

impl<D: ScheduleDomain> Files<D> {
    fn focused_intents(&self) -> Result<Vec<D::Intent>> {
        Ok(intents::<D>(&self.connection)?.into_values().collect())
    }
    fn focused_stage(&self, stage: &str) -> Result<Option<FocusedStage>> {
        if !valid_digest(stage) {
            return Err(locate_error!(state_failed()));
        }
        let active: Option<String> = self
            .connection
            .query_row("SELECT id FROM investigation_intents WHERE stage_key=?1", [stage], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let completed = receipt(&self.connection, stage)?;
        match (active, completed) {
            (Some(key), None) => {
                intent::<D>(&self.connection, &key)?.ok_or_else(|| locate_error!(state_failed()))?;
                Ok(Some(FocusedStage::Outstanding))
            }
            (None, Some(receipt)) => Ok(Some(match &receipt.settlement {
                FocusedSettlement::Completed { .. } => FocusedStage::Completed,
                FocusedSettlement::Cancelled { reason } => {
                    let may_be_asked_again = reason.may_be_asked_again();
                    FocusedStage::Cancelled { key: receipt.key, may_be_asked_again }
                }
            })),
            (None, None) => Ok(None),
            _ => Err(locate_error!(state_failed())),
        }
    }
    fn enqueue_focused(&mut self, candidate: D::Intent, state: ScheduleUpdate) -> Result<ScheduleClock> {
        let FocusMutation::Insert { key, state: focus } =
            state.focused.as_ref().ok_or_else(|| locate_error!(state_failed()))?
        else {
            return Err(locate_error!(state_failed()));
        };
        let identity = D::identity(&candidate)?;
        if !focus.is_valid() || !focus.job.matches(&identity) || *key != identity.key {
            return Err(locate_error!(state_failed()));
        }
        let json = serde_json::to_string(&candidate).map_err(|_| locate_error!(state_failed()))?;
        if json.len() > MAX_INTENT_BYTES {
            return Err(locate_error!(capacity()));
        }
        let transaction = self
            .connection
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        if let Some(existing) = intent::<D>(&transaction, key)? {
            let current = super::scheduler::read_clock(&transaction)?.ok_or_else(|| locate_error!(state_failed()))?;
            let stored_focus: String = transaction
                .query_row("SELECT state_json FROM admission_focused WHERE id=?1", [key], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            if existing == candidate
                && stored_focus == super::scheduler::encode(focus)?
                && serde_json::to_string(&current).map_err(|_| locate_error!(state_failed()))?
                    == serde_json::to_string(&state.clock).map_err(|_| locate_error!(state_failed()))?
            {
                return Ok(current);
            }
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        let (count, bytes): (u32, i64) = transaction
            .query_row(
                "SELECT count(*),coalesce(sum(length(CAST(intent_json AS BLOB))),0) FROM investigation_intents",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        if count as usize >= MAX_FOCUSED_JOBS
            || bytes < 0
            || (bytes as usize).checked_add(json.len()).is_none_or(|bytes| bytes > MAX_INTENTS_BYTES)
        {
            return Err(locate_error!(capacity()));
        }
        if !permits_question(&transaction, identity.episode_id, &identity.episode_stage_key)? {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        if let Some(receipt) = receipt(&transaction, &identity.episode_stage_key)? {
            let permits_another = match &receipt.settlement {
                FocusedSettlement::Completed { .. } => false,
                FocusedSettlement::Cancelled { reason } => receipt.key != *key || reason.may_be_asked_again(),
            };
            if !permits_another
                || receipt.episode_id != identity.episode_id
                || receipt.episode_stage_key != identity.episode_stage_key
            {
                return Err(locate_error!(DeliveryProblem::Conflict.error()));
            }
            let deleted = transaction
                .execute("DELETE FROM investigation_receipts WHERE id=?1", [receipt.key])
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            if deleted != 1 {
                return Err(locate_error!(state_failed()));
            }
        }
        require_receipt_capacity::<D>(&transaction, identity.episode_id)?;
        transaction
            .execute(
                "INSERT INTO investigation_intents VALUES(?1,?2,?3,?4,?5)",
                params![key, identity.episode_id, identity.episode_stage_key, json, digest(json.as_bytes())],
            )
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        super::scheduler::apply_update::<D>(&transaction, &state)?;
        transaction.commit().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        Ok(state.clock)
    }
    fn settle_focused(
        &mut self,
        state: ScheduleUpdate,
        cancelled: Option<DiagnosticAnalysisIssue>,
    ) -> Result<ScheduleClock> {
        let FocusMutation::Remove { key } = state.focused.as_ref().ok_or_else(|| locate_error!(state_failed()))? else {
            return Err(locate_error!(state_failed()));
        };
        let transaction = self
            .connection
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let candidate = intent::<D>(&transaction, key)?.ok_or_else(|| locate_error!(state_failed()))?;
        let json: String = transaction
            .query_row("SELECT state_json FROM admission_focused WHERE id=?1", [key], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let focus: FocusState = super::scheduler::decode(&json)?;
        let identity = D::identity(&candidate)?;
        if !focus.is_valid() || !focus.job.matches(&identity) {
            return Err(locate_error!(state_failed()));
        }
        let settlement = match (&focus.status, cancelled) {
            (FocusStatus::Completed { result }, None) => FocusedSettlement::Completed { result: result.clone() },
            // Nobody can use its result, so the question is as open as one that has none.
            (FocusStatus::Completed { .. }, Some(reason)) => FocusedSettlement::Cancelled { reason },
            (FocusStatus::Pending, Some(reason))
                if matches!(focus.source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent) =>
            {
                FocusedSettlement::Cancelled { reason }
            }
            _ => return Err(locate_error!(state_failed())),
        };
        let clock = super::scheduler::read_clock(&transaction)?.ok_or_else(|| locate_error!(state_failed()))?;
        if clock.pending_job.is_some() {
            return Err(locate_error!(state_failed()));
        }
        require_receipt_capacity::<D>(&transaction, identity.episode_id)?;
        let receipt = FocusedReceipt {
            key: key.clone(),
            episode_id: identity.episode_id.into(),
            episode_stage_key: identity.episode_stage_key,
            settlement,
        };
        if !receipt.is_valid() {
            return Err(locate_error!(state_failed()));
        }
        transaction
            .execute(
                "INSERT INTO investigation_receipts VALUES(?1,?2,?3,?4)",
                params![key, receipt.episode_id, receipt.episode_stage_key, super::scheduler::encode(&receipt)?],
            )
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        super::scheduler::apply_update::<D>(&transaction, &state)?;
        let deleted = transaction
            .execute("DELETE FROM investigation_intents WHERE id=?1", [key])
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        if deleted != 1 {
            return Err(locate_error!(state_failed()));
        }
        transaction.commit().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        Ok(state.clock)
    }
    fn prune_focused_receipts(&mut self, retained: &BTreeSet<String>) -> Result<()> {
        let transaction = self
            .connection
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        for receipt in receipts::<D>(&transaction)? {
            if !retained.contains(&receipt.episode_id) {
                transaction
                    .execute("DELETE FROM investigation_receipts WHERE id=?1", [receipt.key])
                    .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            }
        }
        transaction.commit().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))
    }
}

pub(super) fn receipts<D: ScheduleDomain>(connection: &Connection) -> Result<Vec<FocusedReceipt>> {
    let mut query = connection
        .prepare("SELECT id,episode_id,stage_key,receipt_json FROM investigation_receipts LIMIT ?1")
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    let rows = query
        .query_map([(MAX_RECEIPTS + 1) as u32], StoredReceipt::read)
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    if rows.len() > MAX_RECEIPTS {
        return Err(locate_error!(state_failed()));
    }
    let mut episodes = BTreeMap::<String, usize>::new();
    let mut decoded = Vec::with_capacity(rows.len());
    for row in rows {
        let receipt = row.decode()?;
        let count = episodes.entry(receipt.episode_id.clone()).or_default();
        *count += 1;
        if *count > D::MAX_FOCUSED_STAGES_PER_EPISODE || episodes.len() > MAX_DIAGNOSTIC_EPISODES {
            return Err(locate_error!(state_failed()));
        }
        decoded.push(receipt);
    }
    Ok(decoded)
}

/// The same rule as the scheduler's: no stage twice, and no second question while one of the incident has no result.
fn permits_question(connection: &Connection, episode: &str, stage: &str) -> Result<bool> {
    let failed = |error: rusqlite::Error| journal_failure(locate_error!(state_failed()), &error);
    let mut others = connection
        .prepare(
            "SELECT stage_key,state_json FROM investigation_intents JOIN admission_focused USING(id) WHERE episode_id=?1 OR stage_key=?2",
        )
        .map_err(failed)?;
    let mut others = others.query(params![episode, stage]).map_err(failed)?;
    while let Some(other) = others.next().map_err(failed)? {
        let (key, state): (String, String) = (other.get(0).map_err(failed)?, other.get(1).map_err(failed)?);
        let state: FocusState = super::scheduler::decode(&state)?;
        if key == stage || !state.status.is_completed() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn receipt(connection: &Connection, stage: &str) -> Result<Option<FocusedReceipt>> {
    connection
        .query_row(
            "SELECT id,episode_id,stage_key,receipt_json FROM investigation_receipts WHERE stage_key=?1",
            [stage],
            StoredReceipt::read,
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?
        .map(StoredReceipt::decode)
        .transpose()
}

pub(super) fn require_receipt_capacity<D: ScheduleDomain>(connection: &Connection, episode: &str) -> Result<()> {
    let (total, episodes, stages): (u32, u32, u32) = connection.query_row(
        "SELECT count(*),count(DISTINCT episode_id),coalesce(sum(CASE WHEN episode_id=?1 THEN 1 ELSE 0 END),0) FROM investigation_receipts",
        [episode], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    if total as usize >= MAX_RECEIPTS
        || stages as usize >= D::MAX_FOCUSED_STAGES_PER_EPISODE
        || episodes as usize > MAX_DIAGNOSTIC_EPISODES
        || episodes as usize == MAX_DIAGNOSTIC_EPISODES && stages == 0
    {
        return Err(locate_error!(capacity()));
    }
    Ok(())
}

pub(super) fn intents<D: ScheduleDomain>(connection: &Connection) -> Result<BTreeMap<String, D::Intent>> {
    let mut query = connection
        .prepare(
            "SELECT id,episode_id,stage_key,intent_json,intent_sha FROM investigation_intents ORDER BY id LIMIT ?1",
        )
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    let mut rows = query
        .query([(MAX_FOCUSED_JOBS + 1) as u32])
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    let mut result = BTreeMap::new();
    let mut bytes = 0usize;
    while let Some(row) =
        rows.next().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?
    {
        let key: String =
            row.get(0).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let episode: String =
            row.get(1).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let stage: String =
            row.get(2).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let json: String =
            row.get(3).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let hash: String =
            row.get(4).map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        bytes = bytes.checked_add(json.len()).ok_or_else(|| locate_error!(state_failed()))?;
        if result.len() == MAX_FOCUSED_JOBS || bytes > MAX_INTENTS_BYTES {
            return Err(locate_error!(state_failed()));
        }
        let candidate = decode_intent::<D>(&key, &episode, &stage, &json, &hash)?;
        if result.insert(key, candidate).is_some() {
            return Err(locate_error!(state_failed()));
        }
    }
    Ok(result)
}
pub(super) fn intent<D: ScheduleDomain>(connection: &Connection, key: &str) -> Result<Option<D::Intent>> {
    if !valid_digest(key) {
        return Err(locate_error!(state_failed()));
    }
    let row: Option<(String, String, String, String)> = connection
        .query_row(
            "SELECT episode_id,stage_key,intent_json,intent_sha FROM investigation_intents WHERE id=?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
    row.map(|(episode, stage, json, hash)| decode_intent::<D>(key, &episode, &stage, &json, &hash)).transpose()
}
fn decode_intent<D: ScheduleDomain>(
    key: &str,
    episode: &str,
    stage: &str,
    json: &str,
    hash: &str,
) -> Result<D::Intent> {
    if json.len() > MAX_INTENT_BYTES || digest(json.as_bytes()) != hash {
        return Err(locate_error!(state_failed()));
    }
    let candidate: D::Intent = serde_json::from_str(json).map_err(|_| locate_error!(state_failed()))?;
    let identity = D::identity(&candidate)?;
    if identity.key != key || identity.episode_id != episode || identity.episode_stage_key != stage {
        return Err(locate_error!(state_failed()));
    }
    Ok(candidate)
}
fn decode_receipt(json: &str) -> Result<FocusedReceipt> {
    let receipt: FocusedReceipt = super::scheduler::decode(json)?;
    if !receipt.is_valid() {
        return Err(locate_error!(state_failed()));
    }
    Ok(receipt)
}
fn capacity() -> culprit_model::Error {
    DeliveryProblem::Capacity.error()
}
