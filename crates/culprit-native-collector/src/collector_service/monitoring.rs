//! Standard policy resolves the selected native declarations into the existing fleet, without source work.

use super::*;
use crate::collector::{
    fleet::{
        FleetBackend, FleetCaptureOutcome, FleetMetadataFailure, FleetMetadataResult, FleetSourceAdmission,
        UnsettledReads,
    },
    outbox::UnsettledCapture,
};
use culprit_collector_host::fleet::enrollment::{self, SchedulingScope};
use culprit_model::{
    Error,
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
    plan::digest,
};
use culprit_protocol::recipes::{Asks, Trigger};
use culprit_protocol::{
    CollectionBudget, CollectionSubject, MonitoringEnrollmentSummary, MonitoringGap, MonitoringGapReason,
    MonitoringScheduleSummary, SourcePartition, SourceWorkState,
    collector_fleet::{
        ActivityPolicy, IntervalDiscoveryPage, IntervalDiscoveryRequest, MAX_TARGET_SCHEDULES, MonitoringPolicy,
    },
};
use culprit_read::SourceProfileAdmission as ProfileAdmission;
use std::collections::{BTreeMap, BTreeSet};

const HISTORY_WINDOW_SECONDS: u32 = 3_600;
const QUERY_RECONCILIATION_SECONDS: u32 = 2 * 3_600;
// Leave space for publication delay in sources retaining roughly one hour of samples.
const RESOURCE_WINDOW_SECONDS: u32 = 600;
const MAX_VISIBLE_GAPS: usize = 4_096;

use super::{
    config::{CollectionKey, collection_key},
    file_feeds,
};

pub type SourceProfileAdmission = ProfileAdmission<RecipeSelector>;

pub struct Enrollment {
    pub(super) file_feeds: super::file_feeds::Assignments,
    pub inventory: Option<FleetInventory>,
    pub summary: MonitoringEnrollmentSummary,
    pub profiles: BTreeMap<CollectionKey, SourceProfileAdmission>,
    followup_budgets: BTreeMap<CollectionKey, CollectionBudget>,
    /// By connection. Nothing of it is read until the next start.
    unusable: BTreeMap<String, Error>,
}

/// What a start knows before it plans.
#[derive(Default)]
pub struct Known {
    /// By connection.
    pub unusable: BTreeMap<String, Error>,
    /// What this collector read before it was stopped.
    pub saved: Option<FleetInventory>,
}
impl Known {
    fn saved_target(&self, target: &str) -> Option<&FleetTarget> {
        self.saved.as_ref()?.targets.iter().find(|saved| saved.id == target)
    }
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
    pub fn preview(host: &impl SourceHost, config: &CollectorConfig) -> Result<MonitoringEnrollmentSummary> {
        Ok(Self::plan(host, config, PlanningStage::Declaration, Known::default())?.summary)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn resolve(host: &impl SourceHost, config: &CollectorConfig) -> Result<Self> {
        Self::resolve_knowing(host, config, Known::default())
    }

    pub fn resolve_knowing(host: &impl SourceHost, config: &CollectorConfig, known: Known) -> Result<Self> {
        Self::plan(host, config, PlanningStage::Recovered, known)
    }

    fn plan<H: SourceHost>(host: &H, config: &CollectorConfig, stage: PlanningStage, mut known: Known) -> Result<Self> {
        config.validate()?;
        let assigned = config.inventory.targets.iter().filter(|target| target.shard == config.shard);
        let mut targets = assigned.clone().cloned().collect::<Vec<_>>();
        targets.sort_by(|a, b| a.id.cmp(&b.id));
        let mut selected = BTreeMap::<&str, H::Selected<'_>>::new();
        let file_feeds = match stage {
            PlanningStage::Declaration => Default::default(),
            PlanningStage::Recovered => {
                super::file_feeds::Assignments::resolve(config, host, &mut selected, &mut known.unusable)?
            }
        };
        let mut result = Self {
            file_feeds,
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
            unusable: std::mem::take(&mut known.unusable),
        };
        let configured = match &config.monitoring {
            MonitoringPolicy::Explicit => {
                result.inventory = Some(config.inventory.clone());
                result.name_unusable(config)?;
                result.name_unread_logs(host, config, &[]);
                return Ok(result);
            }
            MonitoringPolicy::Standard { budget } => budget.as_ref(),
        };
        let mut candidates = Vec::new();
        for target in &targets {
            if !result.unusable.contains_key(&target.connection)
                && let Err(error) =
                    result.select(host, target, (config, configured), stage, &mut selected, &mut candidates)
            {
                result.unusable.insert(target.connection.clone(), error);
            }
        }
        drop(selected);
        result.name_unusable(config)?;
        result.keep_saved(&targets, configured, &known, &mut candidates);
        result.schedule(&mut targets, candidates)?;
        result.name_unread_logs(host, config, &targets);
        targets.retain(|target| !target.schedules.is_empty());
        if !targets.is_empty() {
            let inventory = FleetInventory { targets };
            inventory.validate(&config.shard)?;
            result.inventory = Some(inventory);
        }
        Ok(result)
    }

    fn gap(&mut self, target: &str, recipe: Option<&str>, reason: MonitoringGapReason) {
        let recipe_id = recipe.map(str::to_owned);
        self.record(MonitoringGap { target: target.into(), recipe_id, reason, cause: None });
    }

    fn record(&mut self, gap: MonitoringGap) {
        if self.summary.gaps.len() < MAX_VISIBLE_GAPS {
            self.summary.gaps.push(gap);
        } else {
            self.summary.omitted_gaps += 1;
        }
    }

    /// One gap says why nothing of such a target is read. Without any other target there is nothing to start.
    fn name_unusable(&mut self, config: &CollectorConfig) -> Result<()> {
        let mut usable = false;
        for target in config.inventory.targets.iter().filter(|target| target.shard == config.shard) {
            let Some(error) = self.unusable.get(&target.connection) else {
                usable = true;
                continue;
            };
            let cause = Some(error.message.clone());
            self.summary.gaps.retain(|gap| gap.target != target.id);
            let reason = MonitoringGapReason::ConnectionUnusable;
            self.record(MonitoringGap { target: target.id.clone(), recipe_id: None, reason, cause });
        }
        match self.unusable.first_key_value() {
            Some((_, error)) if !usable => Err(error.clone()),
            _ => Ok(()),
        }
    }

    /// Once for each server, however many of its databases are read. They share an admission group. `chosen` are the targets
    /// with the schedules that nobody wrote down.
    fn name_unread_logs(&mut self, host: &impl SourceHost, config: &CollectorConfig, chosen: &[FleetTarget]) {
        let targets = &config.inventory.targets;
        let followed = file_feeds::with_their_log(targets).chain(file_feeds::with_their_log(chosen));
        let mut told: BTreeSet<_> = followed.map(|target| target.admission_group.as_str()).collect();
        for target in targets.iter().filter(|target| target.shard == config.shard) {
            if self.unusable.contains_key(&target.connection) || told.contains(target.admission_group.as_str()) {
                continue;
            }
            // Another gap or the first read says what is wrong with a connection that has no declaration.
            let Ok(source) = host.declared(&target.connection) else { continue };
            told.insert(&target.admission_group);
            if let Some(says) = source.only_in_its_log() {
                let (reason, cause) = (MonitoringGapReason::LogNotRead, Some(says.render()));
                self.record(MonitoringGap { target: target.id.clone(), recipe_id: None, reason, cause });
            }
        }
    }

    /// The reads of an unusable connection keep their place among the others. So neither the others nor their periods
    /// change while it is set aside, and none of its progress is lost. Of several routes to the same data, the one that
    /// has read it so far goes on.
    fn keep_saved(
        &self,
        targets: &[FleetTarget],
        configured: Option<&CollectionBudget>,
        known: &Known,
        candidates: &mut Vec<Candidate>,
    ) {
        for target in targets.iter().filter(|target| self.unusable.contains_key(&target.connection)) {
            candidates.retain(|candidate| candidate.target != target.id);
            for saved in known.saved_target(&target.id).into_iter().flat_map(|saved| &saved.schedules) {
                if target.schedules.iter().any(|explicit| explicit.id == saved.id) {
                    continue;
                }
                let every_seconds = enrollment::preferred_period(&saved.collection, &saved.budget);
                let schedule = FleetSchedule { every_seconds, ..saved.clone() };
                let target = target.id.clone();
                let followup_budget = configured.cloned().unwrap_or_default();
                candidates.push(Candidate { target, schedule, profile: None, followup_budget });
            }
        }
        candidates.sort_by_key(|Candidate { target, schedule, .. }| {
            !known.saved_target(target).is_some_and(|saved| saved.schedules.iter().any(|read| read.id == schedule.id))
        });
    }

    fn select<'h, H: SourceHost>(
        &mut self,
        host: &'h H,
        target: &'h FleetTarget,
        (config, configured): (&CollectorConfig, Option<&CollectionBudget>),
        stage: PlanningStage,
        selected: &mut BTreeMap<&'h str, H::Selected<'h>>,
        candidates: &mut Vec<Candidate>,
    ) -> Result<()> {
        let source = match stage {
            PlanningStage::Declaration => host.declared(&target.connection)?,
            PlanningStage::Recovered => {
                let selected = select_cached(host, selected, &target.connection)?;
                host.enrollable(selected)?
            }
        };
        let eligible =
            source.recipes().iter().filter(|recipe| recipe.is_scheduled_for(&target.subject)).collect::<Vec<_>>();
        if eligible.is_empty() {
            self.gap(&target.id, None, MonitoringGapReason::Undeclared);
            return Ok(());
        }
        for recipe in eligible {
            if target
                .schedules
                .iter()
                .any(|schedule| recipe.selector == RecipeSelector::Collection(schedule.collection.collection()))
            {
                continue;
            }
            // Another connection of the same server has its log already. Each failure would be there twice.
            if recipe.selector == RecipeSelector::Collection(file_feeds::COLLECTION)
                && file_feeds::with_their_log(&config.inventory.targets).any(|other| other.subject == target.subject)
            {
                continue;
            }
            if !source.supports_profile(&recipe.selector) {
                self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::AdmissionUnsupported);
                continue;
            }
            let Some(collection) = self.collection(target, recipe) else {
                continue;
            };
            // Preserve the caller ceiling once; a baseline envelope cannot pay or forbid a distinct question.
            let followup_budget = configured.cloned().unwrap_or_default();
            let standard = || collection.collection().standard_budget();
            let budget = configured.cloned().unwrap_or_else(standard).intersection(&recipe.budget);
            let profile = match &recipe.admission {
                RecipeAdmission::Unqualified => {
                    self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::Unqualified);
                    continue;
                }
                RecipeAdmission::BuiltinSafety(policy) => {
                    if !source.verify_builtin_safety(policy)? {
                        self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::AdmissionUnsupported);
                        continue;
                    }
                    source
                        .revision()
                        .map(|revision| {
                            SourceProfileAdmission::for_builtin(
                                revision.into(),
                                policy.as_ref().clone(),
                                None,
                                budget.clone(),
                                || true,
                            )
                        })
                        .transpose()?
                }
                RecipeAdmission::Measured(receipt) => {
                    let approval =
                        if receipt.scope.subject() == target.subject { source.approval(receipt)? } else { None };
                    let Some(binding) = approval else {
                        self.gap(&target.id, Some(&recipe.id), MonitoringGapReason::MissingApproval);
                        continue;
                    };
                    Some(SourceProfileAdmission::new(
                        source.revision().ok_or_else(invalid)?.into(),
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
            RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => ScheduledCollection::DeadlockHistory {
                window_seconds: HISTORY_WINDOW_SECONDS,
                overlap_seconds: recipe.late_by_seconds,
            },
            RecipeSelector::Collection(TelemetryCollection::QueryHistory) => {
                // A single lane reads recently closed intervals, and after an outage those of the last day.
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

    pub fn backend<'a, H>(&'a self, host: &'a H) -> EnrolledBackend<'a, H> {
        EnrolledBackend {
            host,
            file_feeds: &self.file_feeds,
            profiles: &self.profiles,
            followup_budgets: &self.followup_budgets,
            unusable: &self.unusable,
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

pub(super) fn select_cached<'s, 'h, H: SourceHost>(
    host: &'h H,
    selected: &'s mut BTreeMap<&'h str, H::Selected<'h>>,
    connection: &'h str,
) -> Result<&'s H::Selected<'h>> {
    use std::collections::btree_map::Entry;
    match selected.entry(connection) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => Ok(entry.insert(host.select(connection)?)),
    }
}

pub struct EnrolledBackend<'a, H> {
    file_feeds: &'a super::file_feeds::Assignments,
    host: &'a H,
    profiles: &'a BTreeMap<CollectionKey, SourceProfileAdmission>,
    followup_budgets: &'a BTreeMap<CollectionKey, CollectionBudget>,
    unusable: &'a BTreeMap<String, Error>,
}
impl<H> EnrolledBackend<'_, H> {
    /// Why nothing of this connection is read. No server is asked for it.
    fn require_usable(&self, connection: &str) -> Result<()> {
        match self.unusable.get(connection) {
            Some(error) => {
                Err(locate_error!(Error::invalid(error.message.clone()), "service.source.connection_usable"))
            }
            None => Ok(()),
        }
    }
    fn admit_history(&self, connection: &str, admission: &mut FleetSourceAdmission<'_>) -> Result<()> {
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
impl<H: SourceHost> FleetBackend<BuiltinCaptureFiles> for EnrolledBackend<'_, H> {
    fn validate_target(&self, connection: &str) -> Result<()> {
        // The enrollment has already said what is wrong with it.
        if self.unusable.contains_key(connection) {
            return Ok(());
        }
        if self.file_feeds.file_only(connection) {
            return self.host.require_saved(connection);
        }
        self.host.validate_target(connection)
    }
    fn telemetry_recipes(&self, connection: &str) -> Result<Vec<RecipeDescriptor>> {
        if self.file_feeds.file_only(connection) || self.unusable.contains_key(connection) {
            return Ok(Vec::new());
        }
        self.host.telemetry_recipes(connection)
    }
    fn asks(&self, connection: &str, trigger: Trigger) -> Result<Asks> {
        self.host.asks(connection, trigger)
    }
    fn route_revision(&self, connection: &str) -> Result<Option<String>> {
        if self.unusable.contains_key(connection) {
            return Ok(None);
        }
        self.host.route_revision(connection)
    }
    fn saved_connection(&self, connection: &str) -> Result<Option<String>> {
        if self.unusable.contains_key(connection) {
            return Ok(None);
        }
        self.host.saved_connection(connection)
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
        if self.unusable.contains_key(connection) {
            return Ok(None);
        }
        self.host.qualification_component(connection)
    }
    fn verify_builtin_safety(&self, connection: &str, policy: &BuiltinRecipeSafety) -> Result<bool> {
        self.host.verify_builtin_safety(connection, policy)
    }
    fn verify_cost(
        &self,
        connection: &str,
        receipt: &RecipeCostReceipt,
        source: &CollectionDescription,
        row: &ExportedRecord,
    ) -> Result<bool> {
        self.host.verify_cost(connection, receipt, source, row)
    }
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        mut admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        self.require_usable(connection).map_err(FleetMetadataFailure::not_started)?;
        self.admit_history(connection, &mut admission).map_err(FleetMetadataFailure::not_started)?;
        self.host.discover(connection, request, admission).await
    }
    async fn definitions(
        &self,
        connection: &str,
        request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        mut admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<culprit_protocol::query_definitions::hydration::BodyBatch> {
        self.require_usable(connection).map_err(FleetMetadataFailure::not_started)?;
        self.admit_history(connection, &mut admission).map_err(FleetMetadataFailure::not_started)?;
        self.host.definitions(connection, request, admission).await
    }
    async fn unsettled_reads(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads> {
        self.host.unsettled_reads(captures).await
    }
    async fn check_lost_read(&self, observation_id: &str) -> culprit_protocol::lost_read::ReadEnd {
        self.host.check_lost_read(observation_id).await
    }
    async fn end_lost_read(
        &self,
        observation_id: &str,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> bool {
        self.host.end_lost_read(observation_id, sessions).await
    }
    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        mut admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        if let Err(error) = self.require_usable(connection) {
            return FleetCaptureOutcome {
                result: Err(error),
                diagnostic: None,
                source_work: SourceWorkState::NotStarted,
                attempt: None,
            };
        }
        if let Some(outcome) =
            self.file_feeds.capture(self.host, connection, &request, outbox, cancellation, &admission).await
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
        let outcome = self.host.capture(connection, request, outbox, cancellation, admission).await;
        if let Ok(manifest) = &outcome.result {
            self.file_feeds.heard(connection, manifest);
        }
        outcome
    }
}
