//! Standard policy resolves the selected native declarations into the existing fleet, without source work.

use super::*;
use crate::collector::fleet::{
    FleetBackend, FleetCaptureOutcome, FleetMetadataFailure, FleetMetadataResult, FleetSourceAdmission,
};
use culprit_collector_host::fleet::enrollment::{self, SchedulingScope};
use culprit_model::{
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    plan::digest,
};
use culprit_protocol::RecipePurpose;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, MonitoringEnrollmentSummary, MonitoringGap, MonitoringGapReason,
    MonitoringScheduleSummary, SourcePartition, SourceWorkState,
    collector_fleet::{
        ActivityPolicy, IntervalDiscoveryPage, IntervalDiscoveryRequest, MAX_TARGET_SCHEDULES, MonitoringPolicy,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const HISTORY_WINDOW_SECONDS: u32 = 3_600;
const QUERY_RECONCILIATION_SECONDS: u32 = 2 * 3_600;
// Leave space for publication delay in sources retaining roughly one hour of samples.
const RESOURCE_WINDOW_SECONDS: u32 = 600;
const MAX_VISIBLE_GAPS: usize = 4_096;

use super::config::{CollectionKey, collection_key};

pub(super) struct Enrollment {
    pub(super) file_feeds: super::file_feeds::Assignments,
    pub inventory: Option<FleetInventory>,
    pub summary: MonitoringEnrollmentSummary,
    profiles: BTreeMap<CollectionKey, SourceProfileAdmission>,
    followup_budgets: BTreeMap<CollectionKey, CollectionBudget>,
}
struct Candidate {
    target: String,
    schedule: FleetSchedule,
    profile: Option<SourceProfileAdmission>,
    followup_budget: CollectionBudget,
}

/// Only recovery can supply a live route generation, approved receipts and file readers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlanningStage {
    Declaration,
    Recovered,
}

impl Enrollment {
    pub(super) fn preview(workspace: &Workspace, config: &CollectorConfig) -> Result<MonitoringEnrollmentSummary> {
        Ok(Self::plan(workspace, config, PlanningStage::Declaration)?.summary)
    }

    pub fn resolve(workspace: &Workspace, config: &CollectorConfig) -> Result<Self> {
        Self::plan(workspace, config, PlanningStage::Recovered)
    }

    fn plan(workspace: &Workspace, config: &CollectorConfig, stage: PlanningStage) -> Result<Self> {
        config.validate()?;
        let assigned = config.inventory.targets.iter().filter(|target| target.shard == config.shard);
        let mut result = Self {
            file_feeds: match stage {
                PlanningStage::Declaration => Default::default(),
                PlanningStage::Recovered => super::file_feeds::Assignments::resolve(config, workspace)?,
            },
            inventory: None,
            summary: MonitoringEnrollmentSummary {
                assigned_targets: assigned.clone().count() as u32,
                explicit_schedules: assigned.map(|target| target.schedules.len() as u32).sum(),
                automatic: vec![],
                gaps: vec![],
                omitted_gaps: 0,
            },
            profiles: BTreeMap::new(),
            followup_budgets: BTreeMap::new(),
        };
        let budget = match &config.monitoring {
            MonitoringPolicy::Explicit => {
                result.inventory = Some(config.inventory.clone());
                return Ok(result);
            }
            MonitoringPolicy::Standard { budget } => budget,
        };
        let mut targets =
            config.inventory.targets.iter().filter(|target| target.shard == config.shard).cloned().collect::<Vec<_>>();
        targets.sort_by(|a, b| a.id.cmp(&b.id));
        let mut candidates = Vec::new();
        for target in &targets {
            result.select(workspace, target, budget, stage, &mut candidates)?;
        }
        result.schedule(&mut targets, candidates)?;
        targets.retain(|target| !target.schedules.is_empty());
        if !targets.is_empty() {
            let inventory = FleetInventory { targets };
            inventory.validate(&config.shard)?;
            result.inventory = Some(inventory);
        }
        Ok(result)
    }

    fn gap(&mut self, target: &str, recipe: Option<&str>, reason: MonitoringGapReason) {
        if self.summary.gaps.len() < MAX_VISIBLE_GAPS {
            self.summary.gaps.push(MonitoringGap {
                target: target.into(),
                recipe_id: recipe.map(str::to_owned),
                reason,
            });
        } else {
            self.summary.omitted_gaps += 1;
        }
    }

    fn select(
        &mut self,
        workspace: &Workspace,
        target: &FleetTarget,
        budget: &CollectionBudget,
        stage: PlanningStage,
        candidates: &mut Vec<Candidate>,
    ) -> Result<()> {
        let connections = workspace.connections();
        let (stored, revision) = match stage {
            PlanningStage::Declaration => (workspace.store.get_declared(&target.connection)?, None),
            PlanningStage::Recovered => {
                let saved = connections.saved_route(&target.connection)?;
                (saved.stored, Some(saved.revision))
            }
        };
        let registration = connections.connection_registration_at(&target.connection, &stored)?;
        let eligible = registration
            .telemetry_recipes()
            .iter()
            .filter(|recipe| {
                recipe.purpose == RecipePurpose::Baseline
                    && recipe.subjects.iter().any(|subject| subject.accepts(&target.subject))
            })
            .collect::<Vec<_>>();
        if eligible.is_empty() {
            self.gap(&target.id, None, MonitoringGapReason::Undeclared);
            return Ok(());
        }
        let route = crate::connection::native_revision_for(&stored)?;
        let installed = match stage {
            PlanningStage::Declaration => Vec::new(),
            PlanningStage::Recovered => workspace.qualification_bindings.receipts(&target.connection, &route)?,
        };
        for recipe in eligible {
            if target
                .schedules
                .iter()
                .any(|schedule| recipe.selector == RecipeSelector::Collection(schedule.collection.collection()))
            {
                continue;
            }
            if !registration.supports_profile_source(&recipe.selector) {
                self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::AdmissionUnsupported);
                continue;
            }
            let Some(collection) = self.collection(target, recipe) else {
                continue;
            };
            // Preserve the caller ceiling once; a baseline envelope cannot pay or forbid a distinct question.
            let followup_budget = budget.clone();
            let budget = budget.intersection(&recipe.budget);
            let profile = match &recipe.admission {
                RecipeAdmission::Unqualified => {
                    self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::Unqualified);
                    continue;
                }
                RecipeAdmission::BuiltinSafety(policy) => {
                    if !registration.verify_builtin_safety(policy)? {
                        self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::AdmissionUnsupported);
                        continue;
                    }
                    revision
                        .as_ref()
                        .map(|revision| {
                            SourceProfileAdmission::for_builtin(
                                revision.clone(),
                                policy.as_ref().clone(),
                                None,
                                budget.clone(),
                                || true,
                            )
                        })
                        .transpose()?
                }
                RecipeAdmission::Measured(receipt) => {
                    if !installed.contains(receipt.as_ref())
                        || registration.qualification_component() != Some(&receipt.component)
                        || receipt.scope.subject() != target.subject
                    {
                        self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::MissingApproval);
                        continue;
                    }
                    let Some(binding) =
                        workspace.qualification_bindings.profile_binding(&target.connection, &route, receipt)?
                    else {
                        self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::MissingApproval);
                        continue;
                    };
                    Some(SourceProfileAdmission::new(
                        revision.clone().ok_or_else(invalid)?,
                        receipt.as_ref().clone(),
                        budget.intersection(&receipt.tested_budget),
                        move || binding.is_active(),
                    )?)
                }
            };
            let budget = match profile.as_ref().and_then(SourceProfileAdmission::qualification) {
                Some(receipt) => budget.intersection(&receipt.tested_budget),
                None => budget,
            };
            if u64::from(budget.page_rows) * u64::from(budget.max_pages)
                > culprit_evidence::delivery::contract::MAX_RANGE_RECORDS as u64
            {
                self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::Capacity);
                continue;
            }
            let schedule = FleetSchedule {
                id: recipe.id.clone(),
                every_seconds: enrollment::preferred_period(&collection, &budget),
                jitter_seconds: 0,
                collection,
                budget,
            };
            candidates.push(Candidate { target: target.id.clone(), schedule, profile, followup_budget });
        }
        Ok(())
    }

    fn collection(&mut self, target: &FleetTarget, recipe: &RecipeDescriptor) -> Option<ScheduledCollection> {
        let collection = match &recipe.selector {
            RecipeSelector::Collection(TelemetryCollection::Activity) => {
                ScheduledCollection::Activity { policy: ActivityPolicy::default() }
            }
            RecipeSelector::Collection(TelemetryCollection::Snapshot(dataset)) => {
                let dataset = *dataset;
                let selection = CollectionSelection::plain_snapshot(dataset);
                let request =
                    CollectionRequest { selection, subject: target.subject.clone(), budget: recipe.budget.clone() };
                if request.validate().is_err() {
                    self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::RequiresSelectedTarget);
                    return None;
                }
                ScheduledCollection::Snapshot { dataset }
            }
            RecipeSelector::Collection(TelemetryCollection::ResourceHistory) => {
                ScheduledCollection::ResourceHistory { window_seconds: RESOURCE_WINDOW_SECONDS, overlap_seconds: 0 }
            }
            RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => {
                ScheduledCollection::DeadlockHistory { window_seconds: HISTORY_WINDOW_SECONDS, overlap_seconds: 0 }
            }
            RecipeSelector::Collection(TelemetryCollection::QueryHistory) => {
                // A single current lane reconciles recently closed intervals. Older history requires an explicit lookback.
                ScheduledCollection::QueryHistory {
                    lookback_seconds: QUERY_RECONCILIATION_SECONDS,
                    reconcile_seconds: QUERY_RECONCILIATION_SECONDS,
                }
            }
            _ => {
                self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::RequiresSelectedTarget);
                return None;
            }
        };
        Some(collection)
    }

    fn schedule(&mut self, targets: &mut [FleetTarget], candidates: Vec<Candidate>) -> Result<()> {
        let groups = self.eligible_groups(targets, candidates)?;
        // A rejected declaration consumes no time on another pool. Fit the shared workspace
        // only after each pool has determined its eligible work and sustainable periods.
        let mut admitted = Vec::new();
        for (group, candidates) in groups {
            let explicit = targets
                .iter()
                .filter(|target| target.admission_group == group)
                .flat_map(|target| &target.schedules)
                .collect::<Vec<_>>();
            admitted.extend(self.fit(SchedulingScope::Resource, &explicit, candidates)?);
        }
        let explicit = targets.iter().flat_map(|target| &target.schedules).collect::<Vec<_>>();
        let admitted = self.fit(SchedulingScope::Workspace, &explicit, admitted)?;
        let mut routes = targets.iter_mut().map(|target| (target.id.clone(), target)).collect::<BTreeMap<_, _>>();
        for candidate in admitted {
            let target = routes.get_mut(&candidate.target).ok_or_else(invalid)?;
            candidate.schedule.validate()?;
            let key = collection_key(&target.connection, &target.subject, candidate.schedule.collection.collection())?;
            if self.followup_budgets.insert(key.clone(), candidate.followup_budget).is_some()
                || candidate.profile.is_some_and(|profile| self.profiles.insert(key, profile).is_some())
            {
                return Err(invalid());
            }
            self.summary.automatic.push(MonitoringScheduleSummary {
                target: target.id.clone(),
                recipe_id: candidate.schedule.id.clone(),
                every_seconds: candidate.schedule.every_seconds,
            });
            target.schedules.push(candidate.schedule);
        }
        Ok(())
    }

    fn fit(
        &mut self,
        scope: SchedulingScope,
        explicit: &[&FleetSchedule],
        mut candidates: Vec<Candidate>,
    ) -> Result<Vec<Candidate>> {
        let schedules = candidates.iter().map(|candidate| &candidate.schedule).collect::<Vec<_>>();
        let periods = scope.periods(explicit, &schedules)?;
        candidates.retain_mut(|candidate| {
            let Some(minimum) = periods.and_then(|periods| periods.minimum(&candidate.schedule)) else {
                self.gap(&candidate.target, Some(&candidate.schedule.id), MonitoringGapReason::InfeasibleCadence);
                return false;
            };
            enrollment::apply_period(&mut candidate.schedule, minimum);
            true
        });
        Ok(candidates)
    }

    fn eligible_groups(
        &mut self,
        targets: &[FleetTarget],
        candidates: Vec<Candidate>,
    ) -> Result<BTreeMap<String, Vec<Candidate>>> {
        let routes = targets.iter().map(|target| (target.id.as_str(), target)).collect::<BTreeMap<_, _>>();
        let mut owners: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
        let mut declared = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let target = routes.get(candidate.target.as_str()).copied().ok_or_else(invalid)?;
            let resource = native_resource_key(candidate.profile.as_ref())?;
            if let Some(key) = &resource {
                owners.entry(key.clone()).or_default().insert(&target.admission_group);
            }
            declared.push((target, resource, candidate));
        }
        let mut groups: BTreeMap<String, Vec<Candidate>> = BTreeMap::new();
        let mut shared = BTreeSet::new();
        let mut scheduled = BTreeMap::new();
        for (target, resource, candidate) in declared {
            let ids = scheduled
                .entry(&target.id)
                .or_insert_with(|| target.schedules.iter().map(|job| job.id.clone()).collect::<BTreeSet<_>>());
            let reason = if resource.as_ref().and_then(|key| owners.get(key)).is_some_and(|groups| groups.len() != 1) {
                MonitoringGapReason::SharedAdmissionConflict
            } else if ids.len() >= MAX_TARGET_SCHEDULES {
                MonitoringGapReason::ScheduleCapacity
            } else if ids.contains(&candidate.schedule.id) {
                MonitoringGapReason::ConflictingSchedule
            } else if shared_owner(target, &candidate)?.is_some_and(|key| !shared.insert(key)) {
                MonitoringGapReason::SharedOwnerAlreadyScheduled
            } else {
                ids.insert(candidate.schedule.id.clone());
                groups.entry(target.admission_group.clone()).or_default().push(candidate);
                continue;
            };
            self.gap(&candidate.target, Some(&candidate.schedule.id), reason);
        }
        Ok(groups)
    }

    pub fn backend<'a>(&'a self, workspace: &'a Workspace) -> EnrolledBackend<'a> {
        EnrolledBackend {
            workspace,
            file_feeds: &self.file_feeds,
            profiles: &self.profiles,
            followup_budgets: &self.followup_budgets,
        }
    }
}

fn shared_owner(target: &FleetTarget, candidate: &Candidate) -> Result<Option<String>> {
    let CollectionSubject::Shared { resource } = &target.subject else { return Ok(None) };
    let selector = RecipeSelector::Collection(candidate.schedule.collection.collection());
    let identity = match candidate.profile.as_ref().and_then(SourceProfileAdmission::scope) {
        Some(scope) => serde_json::to_vec(&(scope.target(), scope.partition(), selector)),
        None => serde_json::to_vec(&(resource, selector)),
    };
    Ok(Some(digest(&identity.map_err(|_| invalid())?)))
}

fn native_resource_key(profile: Option<&SourceProfileAdmission>) -> Result<Option<String>> {
    // An unbound database policy has no native member yet. Existing workspace and configured resource-group
    // cadence/admission still apply; a policy identity must never masquerade as a physical server identity.
    let Some(scope) = profile.and_then(SourceProfileAdmission::scope) else {
        return Ok(None);
    };
    let SourcePartition::InstanceLocal { member: Some(member), .. } = scope.partition() else {
        return Err(invalid());
    };
    serde_json::to_vec(member).map(|bytes| Some(digest(&bytes))).map_err(|_| invalid())
}

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::InvalidContract.error()
}

pub(super) struct EnrolledBackend<'a> {
    file_feeds: &'a super::file_feeds::Assignments,
    workspace: &'a Workspace,
    profiles: &'a BTreeMap<CollectionKey, SourceProfileAdmission>,
    followup_budgets: &'a BTreeMap<CollectionKey, CollectionBudget>,
}
impl EnrolledBackend<'_> {
    fn admit_history(&self, connection: &str, admission: &mut FleetSourceAdmission) -> Result<()> {
        if self.file_feeds.file_only(connection) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let key = collection_key(connection, &CollectionSubject::Database, TelemetryCollection::QueryHistory)?;
        if let Some(profile) = self.profiles.get(&key) {
            if admission.route_revision.as_deref() != Some(profile.route_revision())
                || admission.investigation.is_some()
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            admission.profile = Some(profile.clone());
        }
        Ok(())
    }
}
#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for EnrolledBackend<'_> {
    fn validate_target(&self, connection: &str) -> Result<()> {
        if self.file_feeds.file_only(connection) {
            return self.workspace.store.get(connection).map(|_| ());
        }
        self.workspace.validate_target(connection)
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        if self.file_feeds.file_only(connection) {
            return Ok(Vec::new());
        }
        self.workspace.telemetry_recipes(connection)
    }
    fn route_revision(&self, connection: &str) -> Result<Option<String>> {
        FleetBackend::route_revision(self.workspace, connection)
    }
    fn investigation_budget(
        &self,
        connection: &str,
        subject: &CollectionSubject,
        baseline: TelemetryCollection,
    ) -> Result<Option<CollectionBudget>> {
        let key = collection_key(connection, subject, baseline)?;
        // Only an actually enrolled exact key retains this caller ceiling. No explicit/foreign schedule inherits it.
        Ok(self.followup_budgets.get(&key).cloned())
    }
    fn qualification_component(&self, connection: &str) -> Result<Option<culprit_model::ComponentVersion>> {
        FleetBackend::qualification_component(self.workspace, connection)
    }
    fn verify_builtin_safety(&self, connection: &str, policy: &BuiltinRecipeSafety) -> Result<bool> {
        FleetBackend::verify_builtin_safety(self.workspace, connection, policy)
    }
    fn verify_cost(
        &self,
        connection: &str,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        row: &ExportedRecord,
    ) -> Result<bool> {
        self.workspace.connections().verify_telemetry_cost(connection, receipt, source, row)
    }
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        mut admission: FleetSourceAdmission,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        self.admit_history(connection, &mut admission).map_err(FleetMetadataFailure::not_started)?;
        FleetBackend::discover(self.workspace, connection, request, admission).await
    }
    async fn definitions(
        &self,
        connection: &str,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        mut admission: FleetSourceAdmission,
    ) -> FleetMetadataResult<culprit_protocol::query_definitions::hydration::BodyBatch> {
        self.admit_history(connection, &mut admission).map_err(FleetMetadataFailure::not_started)?;
        FleetBackend::definitions(self.workspace, connection, request, admission).await
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        mut admission: FleetSourceAdmission,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        if let Some(outcome) =
            self.file_feeds.capture(self.workspace, connection, &request, outbox, cancellation, &admission).await
        {
            return outcome;
        }
        if self.file_feeds.file_only(connection) {
            return FleetCaptureOutcome {
                result: Err(CollectionStop::SourceUnavailable.error()),
                diagnostic: None,
                source_work: SourceWorkState::NotStarted,
                attempt: None,
            };
        }
        let profile =
            collection_key(connection, &request.subject, request.collection()).map(|key| self.profiles.get(&key));
        match profile {
            Err(error) => {
                return FleetCaptureOutcome {
                    result: Err(error),
                    diagnostic: None,
                    source_work: SourceWorkState::NotStarted,
                    attempt: None,
                };
            }
            Ok(Some(profile)) if admission.investigation.is_none() && profile.matches_request(&request) => {
                if admission.route_revision.as_deref() != Some(profile.route_revision()) {
                    return FleetCaptureOutcome {
                        result: Err(CollectionStop::SourceChanged.error()),
                        diagnostic: None,
                        source_work: SourceWorkState::NotStarted,
                        attempt: None,
                    };
                }
                admission.profile = Some(profile.clone());
            }
            Ok(Some(_)) if admission.investigation.is_none() => {
                return FleetCaptureOutcome {
                    result: Err(CollectionStop::InvalidPage.error()),
                    diagnostic: None,
                    source_work: SourceWorkState::NotStarted,
                    attempt: None,
                };
            }
            _ => (),
        }
        FleetBackend::capture(self.workspace, connection, request, outbox, cancellation, admission).await
    }
}

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure", feature = "auth-azure"))]
pub(super) mod tests;

#[cfg(all(
    test,
    feature = "postgres-native-tests",
    feature = "store-adx",
    feature = "recovery-azure",
    feature = "auth-azure"
))]
mod native_tests;

#[cfg(all(
    test,
    feature = "mysql-native-tests",
    feature = "store-adx",
    feature = "recovery-azure",
    feature = "auth-azure"
))]
mod mysql_native_tests;
#[cfg(all(
    test,
    any(feature = "postgres-native-tests", feature = "mysql-native-tests"),
    feature = "store-adx",
    feature = "recovery-azure",
    feature = "auth-azure"
))]
mod native_support;
