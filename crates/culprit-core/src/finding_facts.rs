//! Core finding evidence with exact native or retained source bindings.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_model::finding::{
    AdviceDisposition, AdviceFacts, ApplicationAdvice, CatalogObjectRef, ElapsedTimeExplanation, FindingBloat,
    FindingCause, FindingLargeRows, FindingLockWait, FindingLogWrite, FindingPlanChange, FindingPlanRecommendation,
    FindingRole, FindingRuntimeVariation, FixActionKind, NothingToCheck, StatementEvidence, StatementQuote,
    WorkloadDependency,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct FindingFacts {
    #[serde(flatten)]
    #[ts(flatten)]
    pub base: culprit_model::finding::FindingFacts,
    /// An exact original cached grant entry, independent of workload query references or current ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_grant: Option<StatementGrantReference>,
    /// The cleanup holder's native identity, independent of the database display subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_holder: Option<String>,
    /// The native cleanup horizon selected by the diagnosis; data and catalog holds are independent.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_horizon: Option<crate::telemetry::CleanupHorizon>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_retention_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_visibility_complete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cleanup_tied_holders: Option<u32>,
    // A retained fast-plan baseline for verifying recovery after it leaves the selected window.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan_baseline: Option<PlanBaseline>,
    /// Dashboard tile signal slot this finding headlines, eliminating check-ID string switches in `views/dashboard/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub signal_slot: Option<DashboardSignalSlot>,
}

impl FindingFacts {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

impl std::ops::Deref for FindingFacts {
    type Target = culprit_model::finding::FindingFacts;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl std::ops::DerefMut for FindingFacts {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}

/// Dashboard signal tile slot headlined by a finding.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum DashboardSignalSlot {
    Deadlocks,
    SlowStorage,
    HeldCleanup,
    ConnectionChurn,
    ReplicaLag,
    LoggedErrors,
    FailingQuery,
    OperationalHealth,
    ClickHouseHealth,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = Self::ENGINE)]
pub struct StatementGrantReference {
    pub snapshot_key: String,
    pub observation_key: String,
    /// Read and native tuple locate a unique original row; consumers do not recreate the opaque hashes.
    pub capture: crate::telemetry::CaptureIdentity,
    pub identity: crate::telemetry::CachedStatementIdentity,
}

/// No SQL or parameters: safe to keep in a digest between scans.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PlanBaseline {
    pub query: String,
    pub mean_ms: f64,
    // Last observed run of the regressed plan. Recovery needs fresh runs after this observation.
    pub observed_until: String,
}

pub const PLAN_VARIANT_MIN_RUNS: f64 = 5.0;

impl PlanBaseline {
    pub(crate) fn recovery_problem(&self, snapshot: &crate::Snapshot) -> Option<String> {
        let unknown = || {
            Some("Fresh, sufficiently sampled plan runs have not established recovery against the earlier fast-plan baseline.".into())
        };
        let Some(w) = snapshot.workload.as_ref().filter(|w| w.kind() == Some(crate::WorkloadKind::QueryStore)) else {
            return unknown();
        };
        if let Some(reason) = snapshot.source_problem(&[crate::source_id::QUERY_STORE]) {
            return Some(reason);
        }
        if snapshot
            .source_outcome(crate::source_id::QUERY_STORE)
            .is_some_and(|o| o.state == crate::SourceState::NotApplicable)
        {
            return unknown();
        }
        let Some(q) = w.queries.iter().find(|q| q.id == self.query) else { return unknown() };
        let Some((start, end)) = w
            .window_start
            .as_deref()
            .and_then(crate::format::epoch_seconds)
            .zip(w.window_end.as_deref().and_then(crate::format::epoch_seconds))
        else {
            return unknown();
        };
        let Some(observed) = crate::format::epoch_seconds(&self.observed_until) else { return unknown() };
        if !self.mean_ms.is_finite() || self.mean_ms < 0.0 || q.workload_plans().is_empty() {
            return unknown();
        }
        let recovered = q.workload_plans().iter().all(|p| {
            let span = p
                .first_seen
                .as_deref()
                .and_then(crate::format::epoch_seconds)
                .zip(p.last_seen.as_deref().and_then(crate::format::epoch_seconds));
            p.executions.is_finite()
                && p.executions >= PLAN_VARIANT_MIN_RUNS
                && p.mean_time_ms.is_finite()
                && p.mean_time_ms >= 0.0
                && span.is_some_and(|(first, last)| first > observed && last >= first && first >= start && last <= end)
                && (p.mean_time_ms < self.mean_ms * 2.0 || p.mean_time_ms - self.mean_ms < 5.0)
        });
        if recovered { None } else { unknown() }
    }
}
