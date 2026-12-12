use crate::{
    AlertCategory, AlertSeverity, AlertTransition, RedactedAlertEvent, SanitizedAlertEvent, deterministic_dedup_key,
    store::{
        DeduplicationState, EpisodeAlertStatus, IncidentIdentity, TrackedAvailability, TrackedEpisode, TrackedFinding,
        valid_history_key,
    },
};
use chrono::{DateTime, Duration, Utc};
use culprit_model::{EngineRefusal, Result, Roster, t};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, btree_map::Entry},
    sync::Arc,
};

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
    pub fn validate(&self) -> Result<()> {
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

    fn deep_link(&self, resource_alias: &str) -> Option<String> {
        let base = self.archive_viewer_origin.as_deref().and_then(culprit_auth::https_origin)?;
        let encoded: String = resource_alias
            .bytes()
            .flat_map(|byte| {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
                    vec![byte as char]
                } else {
                    format!("%{byte:02X}").chars().collect()
                }
            })
            .collect();
        crate::validate_deep_link(&format!("{base}/?resource={encoded}"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentAlertInput {
    #[serde(default)]
    pub engine: Option<culprit_model::EngineId>,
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
    pub culprit_query: Option<String>,
    pub developer_action: String,
    pub verification: String,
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
    #[serde(default)]
    pub engine: Option<culprit_model::EngineId>,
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
    pub query_sql: Option<String>,
    pub developer_action: Option<String>,
    pub verification: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionAlertInput {
    #[serde(default)]
    pub engine: Option<culprit_model::EngineId>,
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
    roster: Arc<Roster>,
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
        Ok(Self { policy, roster })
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

    /// A missing or unadmitted owner refuses the whole batch before any deduplication write.
    fn admit_alert_owners(&self, batch: &AlertBatchInput) -> Result<()> {
        let owners = batch
            .incidents
            .iter()
            .map(|item| item.engine.as_ref())
            .chain(batch.findings.iter().map(|item| item.engine.as_ref()))
            .chain(batch.regressions.iter().map(|item| item.engine.as_ref()));
        for owner in owners {
            match owner {
                Some(owner) => {
                    self.roster.require(owner)?;
                }
                None => return Err(EngineRefusal::unknown("").into()),
            }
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
        let horizon_cutoff = now - Duration::seconds(self.policy.novelty_horizon_seconds as i64);
        let mut emitted = Vec::new();

        self.evaluate_incidents(&batch.incidents, horizon_cutoff, &batch.evaluated_at, state, &mut emitted)?;
        self.evaluate_findings(
            &batch.findings,
            &batch.assessed_finding_resources,
            horizon_cutoff,
            &batch.evaluated_at,
            state,
            &mut emitted,
        )?;
        self.evaluate_regressions(&batch.regressions, horizon_cutoff, state, &mut emitted)?;
        self.evaluate_availability(&batch.availability, state, &mut emitted);

        Ok(emitted)
    }

    fn evaluate_incidents(
        &self,
        incidents: &[IncidentAlertInput],
        horizon_cutoff: DateTime<Utc>,
        evaluated_at: &str,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        for incident in incidents {
            let storage_key = incident.canonical_storage_key();
            let dedup_key = storage_key.dedup_key();
            let first_obs = parse_utc(&incident.first_recorded_observation)?;

            match incident.lifecycle.as_str() {
                "active" => match state.episodes.get(&storage_key).map(|entry| &entry.status) {
                    Some(EpisodeAlertStatus::Triggered | EpisodeAlertStatus::SuppressedBackfill) => {
                        // Revised enrichments, newer Revision numbers, AnalysisId, or rules_version updates never re-page.
                        if let Some(existing) = state.episodes.get_mut(&storage_key) {
                            existing.updated_at = incident.observed_until.clone();
                            existing.headline = incident.title.clone();
                        }
                    }
                    Some(EpisodeAlertStatus::Resolved) | None => {
                        if first_obs < horizon_cutoff {
                            state.episodes.insert(
                                storage_key,
                                TrackedEpisode {
                                    delivered: false,
                                    status: EpisodeAlertStatus::SuppressedBackfill,
                                    first_observed_at: incident.first_recorded_observation.clone(),
                                    updated_at: incident.observed_until.clone(),
                                    resource_alias: incident.connection_alias.clone(),
                                    database_name: incident.database_name.clone(),
                                    environment: incident.environment.clone(),
                                    headline: incident.title.clone(),
                                },
                            );
                            continue;
                        }
                        state.episodes.insert(
                            storage_key,
                            TrackedEpisode {
                                delivered: false,
                                status: EpisodeAlertStatus::Triggered,
                                first_observed_at: incident.first_recorded_observation.clone(),
                                updated_at: incident.observed_until.clone(),
                                resource_alias: incident.connection_alias.clone(),
                                database_name: incident.database_name.clone(),
                                environment: incident.environment.clone(),
                                headline: incident.title.clone(),
                            },
                        );
                        emitted.push(
                            RedactedAlertEvent {
                                dedup_key,
                                category: AlertCategory::Incident,
                                transition: AlertTransition::Triggered,
                                severity: AlertSeverity::Critical,
                                engine: incident.engine.clone(),
                                resource_alias: incident.connection_alias.clone(),
                                database_name: incident.database_name.clone(),
                                environment: incident.environment.clone(),
                                headline: incident.title.clone(),
                                summary: incident.victim_summary.clone(),
                                culprit_query: incident.culprit_query.clone(),
                                victim_summary: Some(incident.victim_summary.clone()),
                                developer_action: Some(incident.developer_action.clone()),
                                verification: Some(incident.verification.clone()),
                                proximity_marks: Vec::new(),
                                observed_at: incident.observed_until.clone(),
                                deep_link: self.policy.deep_link(&incident.connection_alias),
                            }
                            .sanitized_in(&self.roster),
                        );
                    }
                },
                "resolved" => {
                    if let Some(tracked) = state.episodes.get_mut(&storage_key)
                        && tracked.status == EpisodeAlertStatus::Triggered
                    {
                        tracked.status = EpisodeAlertStatus::Resolved;
                        tracked.delivered = false;
                        tracked.updated_at = incident.observed_until.clone();
                        emitted.push(
                            RedactedAlertEvent {
                                dedup_key,
                                category: AlertCategory::Incident,
                                transition: AlertTransition::Resolved,
                                severity: AlertSeverity::Info,
                                engine: incident.engine.clone(),
                                resource_alias: incident.connection_alias.clone(),
                                database_name: incident.database_name.clone(),
                                environment: incident.environment.clone(),
                                headline: incident.title.clone(),
                                summary: t!("notify.event.incident_resolved", alias = &incident.connection_alias),
                                culprit_query: incident.culprit_query.clone(),
                                victim_summary: None,
                                developer_action: None,
                                verification: Some(incident.verification.clone()),
                                proximity_marks: Vec::new(),
                                observed_at: if incident.observed_until.is_empty() {
                                    evaluated_at.to_string()
                                } else {
                                    incident.observed_until.clone()
                                },
                                deep_link: self.policy.deep_link(&incident.connection_alias),
                            }
                            .sanitized_in(&self.roster),
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn evaluate_findings(
        &self,
        findings: &[FindingAlertInput],
        assessed_resources: &BTreeSet<String>,
        horizon_cutoff: DateTime<Utc>,
        evaluated_at: &str,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        let mut active_findings = BTreeSet::new();
        for finding in findings {
            let actionable = matches!(finding.actionability.as_str(), "needs-attention" | "optional-improvement");
            if finding.inactive || finding.severity != "high" || !actionable {
                continue;
            }
            let obs_until = parse_utc(&finding.observed_until)?;
            if obs_until < horizon_cutoff {
                continue;
            }
            active_findings.insert((finding.resource_id.as_str(), finding.finding_id.as_str()));

            let resource_findings = state.findings.entry(finding.resource_id.clone()).or_default();
            let entry = resource_findings.entry(finding.finding_id.clone()).or_insert_with(|| TrackedFinding {
                delivered: false,
                consecutive_windows: 0,
                last_window_until: String::new(),
                alerted: false,
                engine: finding.engine.clone(),
                resource_alias: finding.connection_alias.clone(),
                database_name: finding.database_name.clone(),
                environment: finding.environment.clone(),
                headline: finding.title.clone(),
            });
            if entry.last_window_until != finding.observed_until {
                entry.consecutive_windows = entry.consecutive_windows.saturating_add(1);
                entry.last_window_until = finding.observed_until.clone();
            }
            entry.engine = finding.engine.clone();
            entry.headline = finding.title.clone();
            if !entry.alerted && entry.consecutive_windows >= self.policy.min_consecutive_windows {
                entry.alerted = true;
                emitted.push(
                    RedactedAlertEvent {
                        dedup_key: finding_dedup_key(&finding.resource_id, &finding.finding_id),
                        category: AlertCategory::HighFinding,
                        transition: AlertTransition::Triggered,
                        severity: AlertSeverity::High,
                        engine: finding.engine.clone(),
                        resource_alias: finding.connection_alias.clone(),
                        database_name: finding.database_name.clone(),
                        environment: finding.environment.clone(),
                        headline: finding.title.clone(),
                        summary: finding.summary.clone(),
                        culprit_query: finding.query_sql.clone(),
                        victim_summary: None,
                        developer_action: finding.developer_action.clone(),
                        verification: finding.verification.clone(),
                        proximity_marks: Vec::new(),
                        observed_at: finding.observed_until.clone(),
                        deep_link: self.policy.deep_link(&finding.connection_alias),
                    }
                    .sanitized_in(&self.roster),
                );
            }
        }

        // Resolve previously alerted findings whose resource was completely evaluated without the finding recurring.
        for resource in assessed_resources {
            let Some(records) = state.findings.get_mut(resource) else { continue };
            records.retain(|id, tracked| {
                if active_findings.contains(&(resource.as_str(), id.as_str())) {
                    return true;
                }
                if tracked.alerted {
                    emitted.push(finding_resolution(&self.policy, resource, id, tracked, evaluated_at, &self.roster));
                }
                false
            });
            if records.is_empty() {
                state.findings.remove(resource);
            }
        }
        Ok(())
    }

    fn evaluate_regressions(
        &self,
        regressions: &[RegressionAlertInput],
        horizon_cutoff: DateTime<Utc>,
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) -> Result<()> {
        for regression in regressions {
            let obs_until = parse_utc(&regression.observed_until)?;
            let resource_regressions = state.regressions.entry(regression.resource_id.clone()).or_default();
            let Entry::Vacant(record) = resource_regressions.entry(regression.regression_id.clone()) else { continue };
            record.insert(regression.observed_until.clone());
            if obs_until < horizon_cutoff {
                continue;
            }
            let dedup_key = regression_dedup_key(&regression.resource_id, &regression.regression_id);
            emitted.push(
                RedactedAlertEvent {
                    dedup_key,
                    category: AlertCategory::Regression,
                    transition: AlertTransition::Triggered,
                    severity: AlertSeverity::High,
                    engine: regression.engine.clone(),
                    resource_alias: regression.connection_alias.clone(),
                    database_name: regression.database_name.clone(),
                    environment: regression.environment.clone(),
                    headline: regression.title.clone(),
                    summary: regression.summary.clone(),
                    culprit_query: regression.query_sql.clone(),
                    victim_summary: None,
                    developer_action: regression.developer_action.clone(),
                    verification: regression.verification.clone(),
                    proximity_marks: regression.proximity_marks.clone(),
                    observed_at: regression.observed_until.clone(),
                    deep_link: self.policy.deep_link(&regression.connection_alias),
                }
                .sanitized_in(&self.roster),
            );
        }
        Ok(())
    }

    fn evaluate_availability(
        &self,
        availability: &[AvailabilityAlertInput],
        state: &mut DeduplicationState,
        emitted: &mut Vec<SanitizedAlertEvent>,
    ) {
        for item in availability {
            let healthy = item.state == "observed" && item.input_read_complete && item.context_issues.is_empty();
            let dedup_key = availability_dedup_key(&item.resource_id);

            match state.availability.get_mut(&item.resource_id) {
                Some(tracked) => {
                    if !healthy && !tracked.degraded {
                        tracked.degraded = true;
                        tracked.last_state = item.state.clone();
                        tracked.updated_at = item.observed_at.clone();
                        emitted.push(availability_event(&self.policy, item, dedup_key, true, &self.roster));
                    } else if healthy && tracked.degraded {
                        tracked.degraded = false;
                        tracked.delivered = false;
                        tracked.last_state = item.state.clone();
                        tracked.updated_at = item.observed_at.clone();
                        emitted.push(availability_event(&self.policy, item, dedup_key, false, &self.roster));
                    } else {
                        tracked.last_state = item.state.clone();
                        tracked.updated_at = item.observed_at.clone();
                    }
                }
                None => {
                    state.availability.insert(
                        item.resource_id.clone(),
                        TrackedAvailability {
                            delivered: false,
                            degraded: !healthy,
                            last_state: item.state.clone(),
                            updated_at: item.observed_at.clone(),
                            resource_alias: item.connection_alias.clone(),
                            database_name: item.database_name.clone(),
                            environment: item.environment.clone(),
                        },
                    );
                    if !healthy {
                        emitted.push(availability_event(&self.policy, item, dedup_key, true, &self.roster));
                    }
                }
            }
        }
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

fn finding_resolution(
    policy: &AlertEvaluationPolicy,
    resource_id: &str,
    finding_id: &str,
    tracked: &TrackedFinding,
    evaluated_at: &str,
    roster: &Roster,
) -> SanitizedAlertEvent {
    RedactedAlertEvent {
        dedup_key: finding_dedup_key(resource_id, finding_id),
        category: AlertCategory::HighFinding,
        transition: AlertTransition::Resolved,
        severity: AlertSeverity::Info,
        engine: tracked.engine.clone(),
        resource_alias: tracked.resource_alias.clone(),
        database_name: tracked.database_name.clone(),
        environment: tracked.environment.clone(),
        headline: tracked.headline.clone(),
        summary: t!("notify.event.finding_resolved", alias = &tracked.resource_alias),
        culprit_query: None,
        victim_summary: None,
        developer_action: None,
        verification: None,
        proximity_marks: Vec::new(),
        observed_at: evaluated_at.to_string(),
        deep_link: policy.deep_link(&tracked.resource_alias),
    }
    .sanitized_in(roster)
}

fn availability_event(
    policy: &AlertEvaluationPolicy,
    item: &AvailabilityAlertInput,
    dedup_key: String,
    degraded: bool,
    roster: &Roster,
) -> SanitizedAlertEvent {
    let (transition, severity, headline, summary) = if degraded {
        let issues = if item.context_issues.is_empty() {
            item.state.clone()
        } else {
            format!("{} ({})", item.state, item.context_issues.join(", "))
        };
        (
            AlertTransition::AvailabilityDegraded,
            AlertSeverity::Warning,
            t!("notify.event.availability_degraded_title", alias = &item.connection_alias, state = &item.state),
            t!("notify.event.availability_degraded_summary", alias = &item.connection_alias, detail = &issues),
        )
    } else {
        (
            AlertTransition::AvailabilityRecovered,
            AlertSeverity::Info,
            t!("notify.event.availability_recovered_title", alias = &item.connection_alias),
            t!("notify.event.availability_recovered_summary", alias = &item.connection_alias),
        )
    };
    RedactedAlertEvent {
        dedup_key,
        category: AlertCategory::EvidenceAvailability,
        transition,
        severity,
        engine: None,
        resource_alias: item.connection_alias.clone(),
        database_name: item.database_name.clone(),
        environment: item.environment.clone(),
        headline,
        summary,
        culprit_query: None,
        victim_summary: None,
        developer_action: None,
        verification: None,
        proximity_marks: Vec::new(),
        observed_at: item.observed_at.clone(),
        deep_link: policy.deep_link(&item.connection_alias),
    }
    .sanitized_in(roster)
}

pub(crate) fn parse_utc(value: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| culprit_model::Error::invalid(t!("notify.config.invalid_timestamp")))
}
