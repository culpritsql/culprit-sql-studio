//! Offline analysis runs on sealed evidence. This module has no provider, credential or native query dependency.
mod original_history;
mod planning;
pub(crate) use planning::{continuation_due, long_running_question, long_running_selectors};
mod clickhouse;
mod mssql;
mod mysql;
mod postgres;
mod source_reads;
mod sqlite;
mod transition;
mod yugabyte;
#[cfg(test)]
pub(crate) use transition::set_analysis;
pub(crate) use transition::{record_investigation, set_question_analysis, set_source_read_issue};
#[cfg(test)]
mod tests;
use crate::delivery::diagnostic_recovery;
use crate::delivery::recovery::RecoveryStore;
use crate::outbox::DiagnosticInput;
use crate::outbox::DiagnosticUpdate;
use crate::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{Error, ErrorCode, ErrorDetail, Result};
use culprit_read::cancellation::CollectionCancellation;
use std::time::Duration;

const RECOVERY_READ_TIMEOUT: Duration = Duration::from_secs(30);

pub struct DiagnosticPolicies {
    assignments: Vec<DiagnosticAssignment>,
}
struct DiagnosticAssignment {
    connection: String,
    subject: CollectionSubject,
    policy: ActivityPolicy,
    recipes: Option<Vec<RecipeDescriptor>>,
}
impl DiagnosticPolicies {
    pub fn for_activity(connection: &str, subject: CollectionSubject, policy: ActivityPolicy) -> Result<Self> {
        subject.validate()?;
        policy.validate()?;
        if connection.is_empty() || connection.len() > 256 || connection.chars().any(char::is_control) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Self {
            assignments: vec![DiagnosticAssignment { connection: connection.into(), subject, policy, recipes: None }],
        })
    }
    pub fn from_inventory(inventory: &FleetInventory, shard: &str) -> Result<Self> {
        inventory.validate_assignments(shard)?;
        let assignments = inventory
            .targets
            .iter()
            .filter(|target| target.shard == shard)
            .filter_map(|target| {
                let activity = target.schedules.iter().find_map(|schedule| match &schedule.collection {
                    ScheduledCollection::Activity { policy } => Some(policy.clone()),
                    _ => None,
                });
                let observes_originals = target
                    .schedules
                    .iter()
                    .any(|schedule| DiagnosticSourceKind::supports_collection(schedule.collection.collection()));
                if activity.is_none() && !observes_originals {
                    return None;
                }
                Some(DiagnosticAssignment {
                    connection: target.connection.clone(),
                    subject: target.subject.clone(),
                    // This policy is consumed only for Activity. Source-native conditions keep their own evidence rules.
                    policy: activity.unwrap_or_default(),
                    recipes: None,
                })
            })
            .collect();
        Ok(Self { assignments })
    }
    /// Bind declarations from the selected provider without constructing it or resolving source credentials.
    /// No declaration authorizes native work or identifies the resource behind a saved route.
    pub fn with_recipes(mut self, connection: &str, recipes: Vec<RecipeDescriptor>) -> Result<Self> {
        if !recipe_catalog_is_valid(&recipes) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let recipes = planning::canonical_catalog(recipes)?;
        let mut matched = false;
        for assignment in self.assignments.iter_mut().filter(|assignment| assignment.connection == connection) {
            assignment.recipes = Some(recipes.clone());
            matched = true;
        }
        if !matched {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(self)
    }
    pub(crate) fn connections(&self) -> std::collections::BTreeSet<&str> {
        self.assignments.iter().map(|assignment| assignment.connection.as_str()).collect()
    }
    fn assignment(&self, input: &DiagnosticInput) -> Result<Option<&DiagnosticAssignment>> {
        let target = input.controller_target()?;
        Ok(self
            .assignments
            .iter()
            .find(|assignment| assignment.connection == input.connection && assignment.subject.accepts(target)))
    }
    fn for_input(&self, input: &DiagnosticInput) -> Result<ActivityPolicy> {
        Ok(self.assignment(input)?.map(|assignment| assignment.policy.clone()).unwrap_or_default())
        // Recovered evidence can have no current saved route. Its analysis explicitly stores this policy;
        // a policy match never supplies native identity or authorizes a new connection.
    }
}

/// Process a bounded queue prefix inside the host's existing turn. Cancellation stops between atomic commits.
pub async fn analyze_pending(
    outbox: &mut Outbox,
    policies: &DiagnosticPolicies,
    cancellation: &CollectionCancellation,
    limit: u32,
    recovery: Option<&dyn RecoveryStore>,
) -> Result<u32> {
    if limit == 0 || limit > MAX_DIAGNOSTIC_INPUTS as u32 {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut processed = 0;
    while processed < limit && !cancellation.is_cancelled() {
        let Some(input) = outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await? else {
            break;
        };
        if !Box::pin(analyze_input(outbox, Box::new(input), policies, recovery, cancellation)).await? {
            break;
        }
        processed += 1;
    }
    Ok(processed)
}

/// One selected input retains its original evidence and commits before the bounded queue advances.
/// Heap storage keeps all-family recovery branches out of the caller's suspended queue frame; it creates no
/// task, parallel reader, renewed deadline or independent cancellation/commit owner.
async fn analyze_input(
    outbox: &mut Outbox,
    input: Box<DiagnosticInput>,
    policies: &DiagnosticPolicies,
    recovery: Option<&dyn RecoveryStore>,
    cancellation: &CollectionCancellation,
) -> Result<bool> {
    let Some(input) = Box::pin(original_history::reconcile(outbox, input, recovery, cancellation)).await? else {
        return Ok(false);
    };
    if input.source.observation.is_source_read_result() {
        let Some(original) = source_reads::parents(outbox, &input, recovery, cancellation).await? else {
            return Ok(false);
        };
        let Some(update) = source_reads::analyze(&input, &original, &chrono::Utc::now().to_rfc3339())? else {
            return Ok(false);
        };
        outbox.commit_diagnostics(*input, update).await?;
        return Ok(true);
    }
    if let Some(focus) = input.source.observation.focus()
        && !verify_focus_parent(outbox, &input.connection, focus, recovery, cancellation).await?
    {
        return Ok(false);
    }
    if let Some(intent) = input.investigation_intent()?
        && let DiagnosticExecutionBinding::Shared { owner } = &intent.execution
    {
        let Some((source, row)) = resolve_evidence(outbox, &input.connection, owner, recovery, cancellation).await?
        else {
            return Ok(false);
        };
        if !intent.matches_shared_owner(&source, &row) {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
    }
    let mut update = match native_follow_up(outbox, &input, policies, recovery, cancellation).await? {
        FollowUp::WaitingForParent => return Ok(false),
        FollowUp::Analyzed(update) => *update,
        FollowUp::Standard => analyze(&input, &policies.for_input(&input)?, &chrono::Utc::now().to_rfc3339())?,
    };
    planning::qualify_questions(&input, policies.assignment(&input)?, &mut update)?;
    planning::settle_original_observations(&input, &mut update)?;
    outbox.commit_diagnostics(*input, update).await?;
    Ok(true)
}

enum FollowUp {
    Standard,
    WaitingForParent,
    Analyzed(Box<DiagnosticUpdate>),
}

struct FollowUpContext<'a> {
    outbox: &'a mut Outbox,
    input: &'a DiagnosticInput,
    policies: &'a DiagnosticPolicies,
    recovery: Option<&'a dyn RecoveryStore>,
    cancellation: &'a CollectionCancellation,
}

async fn native_follow_up(
    outbox: &mut Outbox,
    input: &DiagnosticInput,
    policies: &DiagnosticPolicies,
    recovery: Option<&dyn RecoveryStore>,
    cancellation: &CollectionCancellation,
) -> Result<FollowUp> {
    use culprit_core::facts::EngineFact;
    let SourceObservation::Snapshot { header: None, scope: Some(scope), .. } = &input.source.observation else {
        return Ok(FollowUp::Standard);
    };
    let context = FollowUpContext { outbox, input, policies, recovery, cancellation };
    match scope {
        EngineFact::Mssql(fact) => mssql::follow_up(fact, context).await,
        EngineFact::Postgres(fact) => postgres::follow_up(fact, context).await,
        EngineFact::Mysql(fact) => mysql::follow_up(fact, context).await,
        EngineFact::Yugabyte(fact) => yugabyte::follow_up(fact, context).await,
        EngineFact::Sqlite(fact) => sqlite::follow_up(fact, context).await,
        EngineFact::Clickhouse(fact) => clickhouse::follow_up(fact, context).await,
    }
}

/// Drain sealed inputs inside an existing host turn. Each batch is bounded and yields; no source is opened.
pub async fn drain_pending(
    outbox: &mut Outbox,
    policies: &DiagnosticPolicies,
    cancellation: &CollectionCancellation,
    recovery: Option<&dyn RecoveryStore>,
) -> Result<()> {
    while !cancellation.is_cancelled() {
        if analyze_pending(outbox, policies, cancellation, MAX_DIAGNOSTIC_INPUTS as u32, recovery).await?
            < MAX_DIAGNOSTIC_INPUTS as u32
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}

async fn verify_focus_parent(
    outbox: &mut Outbox,
    connection: &str,
    focus: &ActivityRequestFocus,
    recovery: Option<&dyn RecoveryStore>,
    cancellation: &CollectionCancellation,
) -> Result<bool> {
    let Some((source, row)) = resolve_evidence(outbox, connection, &focus.parent, recovery, cancellation).await? else {
        return Ok(false);
    };
    let TelemetryRecord::Activity(original) = &row.record else {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    };
    if !focus.matches_parent(&source, original, &focus.parent) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(true)
}

/// Authenticate exact local evidence first. Only a genuinely absent capture permits bounded archive recovery.
/// Activity parents are cached as evidence only, so a later native reservation can pin the same original row.
/// Other artifacts remain transient. Neither path installs or acknowledges native work.
pub(crate) async fn resolve_evidence(
    outbox: &mut Outbox,
    connection: &str,
    reference: &DiagnosticEvidenceRef,
    recovery: Option<&dyn RecoveryStore>,
    cancellation: &CollectionCancellation,
) -> Result<Option<(CollectionDescription, ExportedRecord)>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let evidence = match outbox.diagnostic_evidence(reference).await {
        Ok(evidence) => evidence,
        Err(error) if error.detail == Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)) => {
            let Some(recovery) = recovery else {
                return Err(error);
            };
            if outbox.recovery_store_id() != Some(recovery.id()) {
                return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
            }
            if reference.stream == TelemetryStream::ActivityObservations {
                let Some(recovered) =
                    read_recovery(recover_activity_evidence(recovery, reference), cancellation).await?
                else {
                    return Ok(None);
                };
                // Cache mutation owns its transaction even if cancellation arrives after the read has settled.
                outbox.cache_diagnostic_evidence(connection, recovered).await?;
                outbox.diagnostic_evidence(reference).await?
            } else {
                let Some(recovered) =
                    read_recovery(diagnostic_recovery::load_diagnostic_evidence(recovery, reference), cancellation)
                        .await?
                else {
                    return Ok(None);
                };
                if recovered.can_cache() {
                    // Shared owner evidence uses the same bounded cache and pin inventory as original activity.
                    // It remains acknowledged evidence only, never a native input or an admission authority.
                    outbox.cache_diagnostic_evidence(connection, recovered.into_cached_input()?).await?;
                    outbox.diagnostic_evidence(reference).await?
                } else {
                    recovered.into_parts()
                }
            }
        }
        Err(error) => return Err(error),
    };
    Ok(Some(evidence))
}

async fn recover_activity_evidence(
    recovery: &dyn RecoveryStore,
    reference: &DiagnosticEvidenceRef,
) -> Result<diagnostic_recovery::RecoveredDiagnosticInput> {
    let advertised = recovery.capture_manifest(&reference.capture).await?;
    diagnostic_recovery::verify_reference(&advertised, reference)?;
    let advertised_digest = advertised.digest()?;
    let recovered = diagnostic_recovery::load_diagnostic_input(recovery, &advertised.range_id).await?;
    if recovered.range().manifest_digest() != advertised_digest {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    diagnostic_recovery::verify_reference(recovered.range().manifest(), reference)?;
    Ok(recovered)
}

async fn read_recovery<T>(
    read: impl std::future::Future<Output = Result<T>>,
    cancellation: &CollectionCancellation,
) -> Result<Option<T>> {
    // No source or cache mutation has started. Dropping this read on shutdown leaves every obligation untouched.
    tokio::select! { biased;
        _ = cancellation.cancelled() => Ok(None),
        result = tokio::time::timeout(RECOVERY_READ_TIMEOUT, read) =>
            result.map_err(|_| locate_error!(Error::new(ErrorCode::Timeout, culprit_model::t!("delivery.storage"))
                .with_detail(ErrorDetail::Delivery(DeliveryProblem::Storage))))?.map(Some),
    }
}

fn analyze(input: &DiagnosticInput, policy: &ActivityPolicy, analyzed_at: &str) -> Result<DiagnosticUpdate> {
    let intent = input.investigation_intent()?;
    let (revisions, checkpoint) = match &input.source.observation {
        SourceObservation::Activity { header: None, scope: None, .. } => {
            let rows = input
                .rows
                .iter()
                .map(|row| match &row.row.record {
                    TelemetryRecord::Activity(observation) => {
                        Ok(DiagnosticActivityRow { reference: &row.reference, observation })
                    }
                    _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
                })
                .collect::<Result<Vec<_>>>()?;
            let update = observe_diagnostic_activity(
                &input.source,
                &input.parent,
                &rows,
                input.checkpoint.as_ref(),
                policy,
                analyzed_at,
            )?;
            (update.revisions, update.checkpoint)
        }
        observation if let Some(analysis) = observation.focused_analysis() => {
            let rows = input.original_rows();
            let update = analysis.interpret(
                &FocusedAnalysisInput {
                    source: &input.source,
                    capture: &input.parent,
                    rows: &rows,
                    analyzed_at,
                    intent: intent.as_ref(),
                },
                input.checkpoint.as_ref(),
            )?;
            (update.revisions, update.checkpoint)
        }
        _ if intent
            .as_ref()
            .is_some_and(|intent| matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. })) =>
        {
            let mut checkpoint =
                input.checkpoint.clone().ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
            checkpoint.input = input.parent.clone();
            (Vec::new(), checkpoint)
        }
        _ if diagnostic_original_source_kind(&input.source).is_some() => {
            let rows = input.original_rows();
            let update = DiagnosticOriginalEvidence::new(&input.source, &input.parent, &rows)?
                .with_replication_history(input.checkpoint.as_ref(), &input.replication_predecessors)?
                .with_counter_predecessors(&input.counter_predecessors)?
                .observe(input.checkpoint.as_ref(), &input.historical_episodes, analyzed_at)?;
            (update.revisions, update.checkpoint)
        }
        _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
    };
    let step_id = digest(
        &serde_json::to_vec(&(
            "diagnostic-analysis-v1",
            input.controller_version,
            &input.parent,
            &input.checkpoint,
            &input.original_history,
            &input.historical_episodes,
            matches!(input.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
                .then_some(policy),
        ))
        .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    );
    Ok(DiagnosticUpdate {
        step_id,
        analyzed_at: analyzed_at.into(),
        revisions,
        historical_episodes: input.historical_episodes.clone(),
        checkpoint,
    })
}
