//! A closed interval can publish counters before every definition body has arrived.
//! Only the engine can turn current native metadata into a version eligible for reuse.

use crate::{CollectionBudget, CollectionStop, NativeReadContext};
use culprit_model::{
    Result,
    plan::{DefinitionPayload, PayloadUnavailable},
    valid_digest,
    workload::StatementOrigin,
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
mod tests;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BodyKind {
    Query,
    Plan,
}

impl BodyKind {
    pub fn limit(self, budget: &CollectionBudget) -> u32 {
        match self {
            Self::Query => budget.max_sql_bytes,
            Self::Plan => budget.max_plan_bytes,
        }
    }
}

/// The digest covers the source incarnation, native identity and definition revision.
/// A database-local identifier alone is never a cache key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyVersion {
    pub kind: BodyKind,
    pub native_id: String,
    /// Database incarnation and immutable parent/plan identity. This survives a recompile.
    pub identity: String,
    pub digest: String,
    pub source_bytes: u32,
}

impl BodyVersion {
    pub fn is_revision_of(&self, other: &Self) -> bool {
        self.kind == other.kind && self.native_id == other.native_id && self.identity == other.identity
    }

    pub fn is_valid(&self) -> bool {
        valid_digest(&self.digest)
            && valid_digest(&self.identity)
            && !self.native_id.is_empty()
            && self.native_id.len() <= 128
            && !self.native_id.chars().any(char::is_control)
            && (1..=self.kind.limit(&CollectionBudget::upper_limits())).contains(&self.source_bytes)
    }
}

/// Statement attribution is derived before comments and literals are removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum DefinitionBody {
    Query { sql: DefinitionPayload, origin: StatementOrigin, monitoring_template_id: Option<String> },
    Plan(DefinitionPayload),
}

impl DefinitionBody {
    pub fn matches(&self, version: &BodyVersion) -> bool {
        let payload = match self {
            Self::Query { sql, origin, monitoring_template_id } if version.kind == BodyKind::Query => {
                if monitoring_template_id
                    .as_deref()
                    .is_some_and(|id| *origin != StatementOrigin::CulpritMonitoring || !valid_digest(id))
                {
                    return false;
                }
                sql
            }
            Self::Plan(plan) if version.kind == BodyKind::Plan => plan,
            _ => return false,
        };
        payload.is_valid()
            && matches!(
                payload,
                DefinitionPayload::Available { .. }
                    | DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed }
            )
    }
}

/// Completed reads always name the exact queue entry they consumed. When a plan
/// recompiles we may have read a different revision of the same incarnation.
/// That body is cached under its observed key and needs a fresh matching header.
pub struct BodyRead {
    pub requested: BodyVersion,
    pub observed: Option<ObservedBody>,
}

pub struct ObservedBody {
    pub version: BodyVersion,
    pub body: DefinitionBody,
}

/// Retrieval and accounting are returned only after the native reader has settled.
pub struct BodyBatch {
    pub reads: Vec<BodyRead>,
    pub cost: crate::read_metrics::ReadCost,
}

impl BodyRead {
    pub fn matches(&self, expected: &BodyVersion) -> bool {
        &self.requested == expected
            && self.observed.as_ref().is_none_or(|observation| {
                let actual = &observation.version;
                actual.is_valid()
                    && actual.is_revision_of(expected)
                    && actual.source_bytes <= expected.source_bytes
                    && observation.body.matches(actual)
            })
    }
}

#[derive(Clone, Debug)]
pub struct BodyRequest {
    pub owner: NativeReadContext,
    pub interval: culprit_model::TelemetryInterval,
    pub versions: Vec<BodyVersion>,
    pub budget: CollectionBudget,
}

// Amortize login and scope verification over a few short statements. The
// scheduler admits one page and never holds the connection between turns.
const MAX_BODY_ROWS: usize = 250;
const MAX_STATEMENTS_PER_BATCH: usize = 3;
const TARGET_STATEMENT_BYTES: u64 = 768 * 1024;

impl BodyRequest {
    /// Reserve a single page even if every returned body grows to the largest
    /// bound used by the projection. An unusually large plan runs alone.
    pub fn batch_len(entries: &[BodyVersion], budget: &CollectionBudget) -> usize {
        let Some(first) = entries.first() else { return 0 };
        let row_limit = MAX_BODY_ROWS.min(budget.page_rows as usize);
        let capacity = u64::from(budget.page_bytes.min(budget.total_bytes));
        let mut maximum = 0u64;
        let mut count = 0;
        for key in entries.iter().take(row_limit) {
            maximum = maximum.max(u64::from(key.source_bytes));
            if key.kind != first.kind
                || (count > 0 && maximum > TARGET_STATEMENT_BYTES)
                || maximum * (count + 1) as u64 > capacity
            {
                break;
            }
            count += 1;
        }
        let statements = MAX_STATEMENTS_PER_BATCH.min(budget.max_pages as usize);
        statement_groups(&entries[..count]).take(statements).map(<[_]>::len).sum()
    }

    /// Keep each native statement independently bounded inside the admitted page.
    pub fn statements(&self) -> impl Iterator<Item = &[BodyVersion]> {
        statement_groups(&self.versions)
    }

    pub fn validate_results(&self, results: &[BodyRead]) -> Result<()> {
        if self.versions.len() != results.len()
            || self.versions.iter().zip(results).any(|(key, result)| !result.matches(key))
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<BodyKind> {
        self.budget.validate()?;
        crate::collector_fleet::bounded_history_bounds(
            &self.interval.from,
            &self.interval.until,
            crate::MAX_HISTORY_WINDOW_SECONDS,
            invalid,
        )?;
        let kind = self.versions.first().ok_or_else(invalid)?.kind;
        let mut ids = std::collections::BTreeSet::new();
        if !self.owner.has_qualified_local_owner()
            || self.interval.native_id.is_empty()
            || Self::batch_len(&self.versions, &self.budget) != self.versions.len()
            || self.versions.iter().any(|entry| {
                entry.kind != kind
                    || !entry.is_valid()
                    || entry.source_bytes > kind.limit(&self.budget)
                    || !ids.insert(&entry.native_id)
            })
        {
            return Err(invalid());
        }
        Ok(kind)
    }
}

fn statement_groups(mut pending: &[BodyVersion]) -> impl Iterator<Item = &[BodyVersion]> {
    std::iter::from_fn(move || {
        let first = pending.first()?;
        let mut bytes = u64::from(first.source_bytes);
        let mut count = 1;
        for key in &pending[1..] {
            bytes += u64::from(key.source_bytes);
            if bytes > TARGET_STATEMENT_BYTES {
                break;
            }
            count += 1;
        }
        let (group, rest) = pending.split_at(count);
        pending = rest;
        Some(group)
    })
}

#[async_trait::async_trait]
pub trait DefinitionLookup: Send + Sync {
    /// Return the exact version or a miss for every key, in order.
    async fn lookup(&self, versions: &[BodyVersion]) -> Result<Vec<Option<DefinitionBody>>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingBody {
    pub version: BodyVersion,
    pub priority: bool,
}

/// The scheduler owns the lookup and commits only misses from a fully verified capture.
#[derive(Clone)]
pub struct HistoryDefinitions {
    index: Arc<dyn DefinitionLookup>,
    missing: Arc<Mutex<Vec<MissingBody>>>,
    reasons: Arc<BTreeMap<String, PayloadUnavailable>>,
}

impl std::fmt::Debug for HistoryDefinitions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryDefinitions").finish_non_exhaustive()
    }
}

impl HistoryDefinitions {
    pub fn new(index: Arc<dyn DefinitionLookup>) -> Self {
        Self { index, missing: Arc::default(), reasons: Arc::default() }
    }

    /// Why the server didn't deliver some versions when it was asked for them, by their digest.
    pub fn explained_by(self, reasons: BTreeMap<String, PayloadUnavailable>) -> Self {
        Self { reasons: Arc::new(reasons), ..self }
    }

    /// Why a body is missing. Nobody has asked for it yet unless there is another reason.
    pub fn why_missing(&self, version: &BodyVersion) -> PayloadUnavailable {
        self.reasons.get(&version.digest).copied().unwrap_or(PayloadUnavailable::NotCollected)
    }

    pub async fn lookup(&self, keys: &[BodyVersion]) -> Result<Vec<Option<DefinitionBody>>> {
        if keys.is_empty() {
            return Ok(vec![]);
        }
        if keys.iter().any(|v| !v.is_valid()) {
            return Err(invalid());
        }
        let bodies = self.index.lookup(keys).await?;
        if bodies.len() != keys.len()
            || bodies.iter().zip(keys).any(|(body, key)| body.as_ref().is_some_and(|value| !value.matches(key)))
        {
            return Err(invalid());
        }
        Ok(bodies)
    }

    pub fn defer(&self, body: MissingBody) -> Result<()> {
        const MAX_DEFERRED_DEFINITIONS: usize = 20_000;
        if !body.version.is_valid() {
            return Err(invalid());
        }
        let mut pending = self.missing.lock().map_err(|_| invalid())?;
        if pending.len() >= MAX_DEFERRED_DEFINITIONS {
            return Err(CollectionStop::RowLimit.error());
        }
        pending.push(body);
        Ok(())
    }

    pub fn take_missing(&self) -> Result<Vec<MissingBody>> {
        let mut rows = std::mem::take(&mut *self.missing.lock().map_err(|_| invalid())?);
        // Group similar sizes within each tier so a single large plan cannot shrink every batch.
        rows.sort_by_key(|row| (!row.priority, row.version.kind, row.version.source_bytes));
        Ok(rows)
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
