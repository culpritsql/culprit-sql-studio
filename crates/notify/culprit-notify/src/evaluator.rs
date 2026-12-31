use crate::{
    AlertCategory, AlertSeverity, AlertTransition, SanitizedAlertEvent, deterministic_dedup_key,
    event::{AlertFacts, AlertedStatement, CaseStatement},
    store::{DeduplicationState, IncidentIdentity, valid_history_key},
};
use chrono::{DateTime, Duration, Utc};
use culprit_model::{EngineId, Result, Roster, moment::Happened, t};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, btree_map::Entry},
    sync::Arc,
};

mod availability;
mod findings;
mod incidents;
mod moments;
#[cfg(test)]
pub(crate) use moments::QUIET_HOURS;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertEvaluationPolicy {
    /// Suppress newly discovered captures older than `evaluated_at - novelty_horizon_seconds` during catch-up/backfill.
    #[serde(default = "default_novelty_horizon_seconds")]
    pub novelty_horizon_seconds: u64,
    /// Consecutive distinct evaluation windows required before alerting on a persistent high-severity finding.
    #[serde(default = "default_min_consecutive_windows")]
    pub min_consecutive_windows: u32,
    /// Optional validated HTTPS archive viewer base URL for deep links (`https://archives.example.com`).
    #[serde(default)]
    pub archive_viewer_origin: Option<String>,
}

fn default_novelty_horizon_seconds() -> u64 {
    3_600
}

fn default_min_consecutive_windows() -> u32 {
    2
}

impl Default for AlertEvaluationPolicy {
    fn default() -> Self {
        Self {
            novelty_horizon_seconds: default_novelty_horizon_seconds(),
            min_consecutive_windows: default_min_consecutive_windows(),
            archive_viewer_origin: None,
        }
    }
}

impl AlertEvaluationPolicy {
    fn novelty_horizon(&self) -> Result<Duration> {
        i64::try_from(self.novelty_horizon_seconds)
            .ok()
            .and_then(Duration::try_seconds)
            .ok_or_else(|| culprit_model::Error::invalid(t!("notify.config.invalid_policy")))
    }

    pub fn validate(&self) -> Result<()> {
        self.novelty_horizon()?;
        if self.novelty_horizon_seconds == 0 || self.min_consecutive_windows == 0 || self.min_consecutive_windows > 32 {
            return Err(culprit_model::Error::invalid(t!("notify.config.invalid_policy")));
        }
        if let Some(origin) = &self.archive_viewer_origin
            && culprit_auth::https_origin(origin).is_none()
        {
            return Err(culprit_model::Error::invalid(t!("notify.config.invalid_origin")));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentAlertInput {
    pub engine: EngineId,
    pub target_id: String,
    pub original_scope_id: String,
    pub original_source: String,
    pub episode_id: String,
    pub controller_version: i64,
    pub revision: String,
    pub lifecycle: String,
    pub first_recorded_observation: String,
    pub observed_until: String,
    pub connection_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub title: String,
    pub victim_summary: String,
    /// `None` if the case names no statement whose text is known.
    pub statement: Option<CaseStatement>,
    pub developer_action: String,
    pub verification: String,
    /// The columns `GoesOnIn` and `GoesOnAt` of the recorded incidents: the incident in which this one goes on, and its
    /// connection if it has arrived too.
    #[serde(default)]
    pub goes_on_in: Option<String>,
    #[serde(default)]
    pub goes_on_at: Option<String>,
    /// The column `Happened` of an incident that was over at once.
    #[serde(default)]
    pub happened: Option<Happened>,
}

impl IncidentAlertInput {
    pub fn canonical_storage_key(&self) -> IncidentIdentity {
        IncidentIdentity {
            target_id: self.target_id.clone(),
            original_scope_id: self.original_scope_id.clone(),
            original_source: self.original_source.clone(),
            episode_id: self.episode_id.clone(),
            controller_version: self.controller_version,
        }
    }

    pub fn dedup_key(&self) -> String {
        self.canonical_storage_key().dedup_key()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingAlertInput {
    pub engine: EngineId,
    pub resource_id: String,
    pub finding_id: String,
    pub check_id: String,
    pub severity: String,
    pub actionability: String,
    pub inactive: bool,
    pub observed_from: String,
    pub observed_until: String,
    pub connection_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub title: String,
    pub summary: String,
    pub statement: Option<CaseStatement>,
    pub developer_action: Option<String>,
    pub verification: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionAlertInput {
    pub engine: EngineId,
    pub resource_id: String,
    pub regression_id: String,
    pub observed_until: String,
    pub connection_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub title: String,
    pub summary: String,
    pub query_sql: Option<String>,
    pub developer_action: Option<String>,
    pub verification: Option<String>,
    /// Co-occurring timeline events (`culprit mark` deploy markers, index/setting changes) in the window.
    #[serde(default)]
    pub proximity_marks: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvailabilityAlertInput {
    pub resource_id: String,
    pub connection_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    /// StatusNow state (`"observed"`, `"stale"`, `"partial"`, `"incomplete-output"`, `"collector-failing"`, etc.).
    pub state: String,
    pub input_read_complete: bool,
    #[serde(default)]
    pub context_issues: Vec<String>,
    pub observed_at: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBatchInput {
    pub evaluated_at: String,
    #[serde(default)]
    pub incidents: Vec<IncidentAlertInput>,
    #[serde(default)]
    pub findings: Vec<FindingAlertInput>,
    #[serde(default)]
    pub regressions: Vec<RegressionAlertInput>,
    /// Resources whose active findings were completely evaluated in this batch, allowing absent findings to resolve.
    #[serde(default)]
    pub assessed_finding_resources: BTreeSet<String>,
    #[serde(default)]
    pub availability: Vec<AvailabilityAlertInput>,
}

/// Pure, deterministic alert evaluator (`(AlertBatchInput, &mut DeduplicationState) -> Vec<SanitizedAlertEvent>`).
pub struct AlertEvaluator {
    policy: AlertEvaluationPolicy,
    pub(crate) disclosure: AlertDisclosure,
}

/// Journal replay uses exactly the roster and validated archive origin used for publication.
#[derive(Clone)]
pub(crate) struct AlertDisclosure {
    pub roster: Arc<Roster>,
    pub archive_origin: Option<String>,
}

impl AlertDisclosure {
    /// An unavailable engine does not invalidate saved history. The caller can restore the owner and retry.
    pub(crate) fn require_saved_engine(&self, engine: &EngineId) -> Result<()> {
        self.roster.require(engine).map_err(|error| error.with_hint(t!("notify.store.preserved")))?;
        Ok(())
    }
}

/// An immutable borrow keeps the input's validated history keys intact until evaluation.
pub struct ValidatedAlertBatch<'a>(&'a AlertBatchInput);

impl AlertBatchInput {
    pub fn validate_history_keys(&self) -> Result<ValidatedAlertBatch<'_>> {
        if self.incidents.iter().all(|incident| incident.canonical_storage_key().valid())
            && self
                .findings
                .iter()
                .all(|finding| valid_history_key(&finding.resource_id) && valid_history_key(&finding.finding_id))
            && self.regressions.iter().all(|regression| {
                valid_history_key(&regression.resource_id) && valid_history_key(&regression.regression_id)
            })
            && self.availability.iter().all(|item| valid_history_key(&item.resource_id))
            && self.assessed_finding_resources.iter().all(|resource| valid_history_key(resource))
        {
            Ok(ValidatedAlertBatch(self))
        } else {
            Err(culprit_model::Error::invalid(t!("notify.config.invalid_history_key")))
        }
    }
}

impl AlertEvaluator {
    #[cfg(test)]
    pub(crate) fn new(policy: AlertEvaluationPolicy) -> Result<Self> {
        Self::new_in(policy, Arc::new(culprit_portable_roster::builtin_roster()))
    }

    pub fn new_in(policy: AlertEvaluationPolicy, roster: Arc<Roster>) -> Result<Self> {
        policy.validate()?;
        let archive_origin = policy.archive_viewer_origin.as_deref().and_then(culprit_auth::https_origin);
        Ok(Self { policy, disclosure: AlertDisclosure { roster, archive_origin } })
    }

    fn publish(&self, facts: AlertFacts<'_>) -> SanitizedAlertEvent {
        facts.publish(&self.disclosure.roster, self.disclosure.archive_origin.as_deref())
    }

    pub fn evaluate(
        &self,
        batch: &AlertBatchInput,
        state: &mut DeduplicationState,
    ) -> Result<Vec<SanitizedAlertEvent>> {
        self.evaluate_validated(batch.validate_history_keys()?, state)
    }

    pub fn evaluate_validated(
        &self,
        batch: ValidatedAlertBatch<'_>,
        state: &mut DeduplicationState,
    ) -> Result<Vec<SanitizedAlertEvent>> {
        let mut next = state.clone();
        let events = self.apply(batch, &mut next)?;
        next.mark_closed_openings(&events);
        next.retain_delivery_history(&events)?;
        *state = next;
        Ok(events)
    }

    /// Route every event before deciding which history those deliveries need.
    pub fn evaluate_for_routes(
        &self,
        batch: ValidatedAlertBatch<'_>,
        mut state: DeduplicationState,
        notifier: &crate::Notifier,
        routes: &[crate::NotificationRoute],
    ) -> Result<(Vec<SanitizedAlertEvent>, DeduplicationState)> {
        let queued_at = &batch.0.evaluated_at;
        let events = self.apply(batch, &mut state)?;
        notifier.enqueue_events(&events, routes, queued_at, &mut state)?;
        state.enforce_bounds()?;
        Ok((events, state))
    }

    /// Admit every owner before changing any deduplication history.
    fn admit_alert_owners(&self, batch: &AlertBatchInput) -> Result<()> {
        let owners = batch
            .incidents
            .iter()
            .map(|item| &item.engine)
            .chain(batch.findings.iter().map(|item| &item.engine))
            .chain(batch.regressions.iter().map(|item| &item.engine));
        for owner in owners {
            self.disclosure.roster.require(owner)?;
        }
        Ok(())
    }

    fn apply(
        &self,
        batch: ValidatedAlertBatch<'_>,
        state: &mut DeduplicationState,
    ) -> Result<Vec<SanitizedAlertEvent>> {
        let batch = batch.0;
        self.admit_alert_owners(batch)?;
        let now = parse_utc(&batch.evaluated_at)?;
        let horizon_cutoff = now
            .checked_sub_signed(self.policy.novelty_horizon()?)
            .ok_or_else(|| culprit_model::Error::invalid(t!("notify.config.invalid_policy")))?;
        let mut emitted = Vec::new();

        self.evaluate_incidents(&batch.incidents, horizon_cutoff, state, &mut emitted)?;
        self.evaluate_moments(&batch.incidents, now, state, &mut emitted)?;
        self.evaluate_findings(batch, now, horizon_cutoff, state, &mut emitted)?;
        self.evaluate_regressions(&batch.regressions, horizon_cutoff, state, &mut emitted)?;
        self.evaluate_availability(&batch.availability, state, &mut emitted)?;

        Ok(emitted)
    }

    fn evaluate_regressions(
        &self,
        regressions: &[RegressionAlertInput],
        horizon_cutoff: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        // A regression pages only on discovery. A later copy cannot make a backfilled
        // regression new. On equal instants use the identity and the facts sent to routes.
        let mut observations = regressions
            .iter()
            .map(|row| parse_utc(&row.observed_until).map(|until| (until, row)))
            .collect::<Result<Vec<_>>>()?;
        observations.sort_by_key(|&(until, row)| {
            (
                until,
                &row.resource_id,
                &row.regression_id,
                &row.engine,
                row.database_name.is_some(),
                &row.environment,
                &row.query_sql,
            )
        });
        for (obs_until, regression) in observations {
            let resource_regressions = state.regressions.entry(regression.resource_id.clone()).or_default();
            let Entry::Vacant(record) = resource_regressions.entry(regression.regression_id.clone()) else { continue };
            let observed_at = record.insert(timestamp(obs_until));
            if obs_until < horizon_cutoff {
                continue;
            }
            let dedup_key = regression_dedup_key(&regression.resource_id, &regression.regression_id);
            emitted.push(self.publish(AlertFacts {
                dedup_key,
                category: AlertCategory::Regression,
                transition: AlertTransition::Triggered,
                severity: AlertSeverity::High,
                engine: Some(&regression.engine),
                resource: &regression.connection_alias,
                database: regression.database_name.as_deref(),
                environment: regression.environment.as_deref(),
                statement: regression.query_sql.clone().map(|sql| AlertedStatement::Comparison { sql }),
                observed_at,
                course: None,
                availability: None,
            }));
        }
        Ok(())
    }
}

pub(crate) fn availability_dedup_key(resource_id: &str) -> String {
    deterministic_dedup_key(AlertCategory::EvidenceAvailability, &[resource_id])
}

pub(crate) fn regression_dedup_key(resource_id: &str, regression_id: &str) -> String {
    deterministic_dedup_key(AlertCategory::Regression, &[resource_id, regression_id])
}

pub(crate) fn finding_dedup_key(resource_id: &str, finding_id: &str) -> String {
    deterministic_dedup_key(AlertCategory::HighFinding, &[resource_id, finding_id])
}

fn availability_event(
    evaluator: &AlertEvaluator,
    item: &AvailabilityAlertInput,
    dedup_key: String,
    degraded: bool,
    observed_at: &str,
) -> SanitizedAlertEvent {
    let (transition, severity) = if degraded {
        (AlertTransition::AvailabilityDegraded, AlertSeverity::Warning)
    } else {
        (AlertTransition::AvailabilityRecovered, AlertSeverity::Info)
    };
    evaluator.publish(AlertFacts {
        dedup_key,
        category: AlertCategory::EvidenceAvailability,
        transition,
        severity,
        engine: None,
        resource: &item.connection_alias,
        database: item.database_name.as_deref(),
        environment: item.environment.as_deref(),
        statement: None,
        observed_at,
        // Evidence that is current but has a gap is what the status query calls partial.
        course: None,
        availability: degraded.then_some(if item.state == "observed" { "partial" } else { item.state.as_str() }),
    })
}

pub(crate) fn parse_utc(value: &str) -> Result<DateTime<Utc>> {
    culprit_model::parse_utc_instant(value)
        .map_err(|_| culprit_model::Error::invalid(t!("notify.config.invalid_timestamp")))
}

pub(crate) fn timestamp(instant: DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}
