use crate::{
    CheckDecl, SavedHours, SharedCheck,
    captured::Captured,
    engine_policy::{AnalysisPolicies, EngineAnalysisPolicy, PlanAnalysisPolicy},
    index_remedy::{ExistingIndexAdvice, ExistingIndexChange},
    outlook::{EarlierLevels, SoonFull},
};
use culprit_model::catalog::IndexStat;
use culprit_model::finding::DashboardSignalSlot;
use culprit_model::outlook::LimitReading;
use culprit_model::plan::deadlock::RepeatedDeadlock;
use culprit_model::wait_resources::RepeatedWait;
use culprit_model::workload::{PlanVariant, QueryStat, sampled::SampledHour, share::ContendedTime};
use culprit_model::{
    CheckPlans, Engine, EngineOwners, EngineRefusal, Environment, Fix, GenericSection, JobEntryRow, JobsSection,
    Metric, OwnerVisitor, Profile, ResolvedServer, Result, SectionProvenance, ServerInfo, SharedResourceIdentity,
    SnapshotBase, UtcInstant, parse_utc_instant,
};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// How the plans of each query ran on the day up to a saved hour, by the ID of the query. A plan that another one replaced
/// before that day has its runs too, from the last day that it ran.
pub type PlansOfDay = BTreeMap<String, Vec<PlanVariant>>;

/// For so many days after its last run, a replaced plan is in [`PlansOfDay`].
pub const DAYS_WITH_A_REPLACED_PLAN: u16 = 10;

/// Positive configuration cases selected by the owner from a qualified settings read.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum ConfigCase {
    WorkloadCaptureOff,
    WorkloadCaptureReadOnly { reason: u64, remedy: CaptureModeRemedy, maximum_mib: Option<f64> },
    WorkloadCaptureNearlyFull { used_mib: f64, maximum_mib: f64 },
    WorkloadCaptureAll { statements: Option<f64>, busy: bool },
    WorkloadWaitCaptureOff,
}

impl ConfigCase {
    /// Both operation-mode cases occupy the same finding slot.
    fn order(&self) -> u8 {
        match self {
            Self::WorkloadCaptureOff | Self::WorkloadCaptureReadOnly { .. } => 0,
            Self::WorkloadCaptureNearlyFull { .. } => 1,
            Self::WorkloadCaptureAll { .. } => 2,
            Self::WorkloadWaitCaptureOff => 3,
        }
    }

    fn cases_are_ordered_and_consistent(cases: &[Self]) -> bool {
        cases.iter().zip(cases.iter().skip(1)).all(|(before, after)| {
            before.order() < after.order()
                && !matches!(before, Self::WorkloadCaptureOff)
                && !matches!(
                    (before, after),
                    (Self::WorkloadCaptureReadOnly { .. }, Self::WorkloadCaptureNearlyFull { .. })
                )
        })
    }

    fn is_valid(&self) -> bool {
        let measured = |value: f64| value.is_finite() && value >= 0.0;
        match *self {
            Self::WorkloadCaptureOff | Self::WorkloadWaitCaptureOff => true,
            Self::WorkloadCaptureReadOnly { maximum_mib, .. } => maximum_mib.is_none_or(measured),
            Self::WorkloadCaptureNearlyFull { used_mib, maximum_mib } => {
                measured(used_mib) && measured(maximum_mib) && maximum_mib > 0.0
            }
            Self::WorkloadCaptureAll { statements, busy } => {
                statements.is_none_or(measured) && (!busy || statements.is_some_and(|count| count > 0.0))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CaptureModeRemedy {
    Room,
    AutomaticCapture,
    Disk,
    Wait,
    /// Somebody set it, perhaps on purpose.
    Resume,
}

#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DashboardSignal {
    pub slot: DashboardSignalSlot,
    pub metrics: Vec<Metric>,
}

/// Carries the origin projected by the owner from the qualified input receipt.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Contributed<T> {
    provenance: SectionProvenance,
    value: T,
}

impl<T> Contributed<T> {
    pub fn new(provenance: SectionProvenance, value: T) -> Self {
        Self { provenance, value }
    }
}

impl<T: PartialEq> Contributed<T> {
    /// Keep a supplied case when the independently projected evidence agrees.
    /// The caller checks both origins against the same acquisition.
    pub fn reconcile(supplied: &mut Option<Self>, projected: Option<Self>) -> Result<()> {
        match (supplied.as_ref(), projected) {
            (Some(current), Some(projected)) if current.value != projected.value => {
                Err(EngineRefusal::InvalidSource.into())
            }
            (None, projected) => {
                *supplied = projected;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// The composition root supplies only contributions actually established for this acquisition.
#[derive(Clone, Debug, Default, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Contributions {
    pub config_cases: Option<Contributed<Vec<ConfigCase>>>,
    pub automatic_plan_correction: Option<Contributed<bool>>,
    pub dashboard: Option<Contributed<Vec<DashboardSignal>>>,
    pub jobs: Option<JobsSection<JobEntryRow>>,
    pub sections: Vec<GenericSection>,
    /// The server, pool, cluster or node that all of the evidence is about. `None` for a scan of one database.
    pub whole_server: Option<SharedResourceIdentity>,
    /// What a saved capture brought itself. `None` for a scan, which is about everything that it has.
    pub captured: Option<Captured>,
    /// How full the limits of this database were before. `None` where nobody keeps the hours.
    pub earlier_levels: Option<EarlierLevels>,
    /// What many sessions waited for at once, if this hour is the first to show it. `None` where nobody keeps the hours.
    pub repeated_waits: Option<Vec<RepeatedWait>>,
    /// How often each deadlock that a saved capture has came back. `None` for a scan, whose own window is long enough.
    pub repeated_deadlocks: Option<Vec<RepeatedDeadlock>>,
    /// The statements that were active for much longer than before, in an hour that has just ended. `None` where nobody
    /// keeps the hours.
    pub sampled_hours: Option<Vec<SampledHour>>,
    /// `None` for a scan, whose own window is long enough, and where nobody keeps the hours.
    pub plans_of_day: Option<PlansOfDay>,
}

impl Contributions {
    fn measurements_are_valid(&self) -> bool {
        self.config_cases.as_ref().is_none_or(|slot| {
            slot.value.iter().all(ConfigCase::is_valid) && ConfigCase::cases_are_ordered_and_consistent(&slot.value)
        }) && self.dashboard.as_ref().is_none_or(|slot| {
            slot.value.iter().flat_map(|signal| &signal.metrics).all(|metric| metric.value.is_finite())
        }) && self.sampled_hours.iter().flatten().all(SampledHour::is_valid)
    }
}

pub struct Scan<'s> {
    base: &'s SnapshotBase,
    engine: Engine,
    contributions: &'s Contributions,
    application_positions: OnceLock<Vec<usize>>,
    policy: Option<&'static EngineAnalysisPolicy>,
    pub(crate) opt_in_checks: &'static [SharedCheck],
}

impl<'s> Scan<'s> {
    /// The caller admits the saved graph and supplies a roster-issued handle for the root.
    /// Contributions must originate in the paired acquisition before a check can see them.
    /// The policies say how the scan's engine wants its evidence read.
    pub fn open(
        base: &'s SnapshotBase,
        engine: Engine,
        contributions: &'s Contributions,
        policies: &AnalysisPolicies,
    ) -> Result<Self> {
        let claims = OwnerVisitor::collect(contributions).map_err(|_| EngineRefusal::InvalidSource)?;
        Self::check_origins(base, contributions)?;
        let scan = Self {
            base,
            engine,
            contributions,
            application_positions: OnceLock::new(),
            policy: policies.get(engine),
            opt_in_checks: policies.opt_in_checks(engine),
        };
        if scan.server().engine != engine.id() {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let owner = engine.id();
        claims.admit(
            |id| if *id == owner { Ok(()) } else { Err(EngineRefusal::InvalidSource) },
            || EngineRefusal::InvalidSource,
        )?;
        Ok(scan)
    }

    /// Whether this scan's engine runs the check, and the check may judge what the scan is about.
    pub fn runs(&self, declaration: &CheckDecl) -> bool {
        declaration.applies(self.engine, self.opt_in_checks) && self.is_for(declaration)
    }

    /// Whether the check may judge what the scan is about, on any engine.
    pub fn is_for(&self, declaration: &CheckDecl) -> bool {
        declaration.judges.covers(self.whole_server())
            && declaration.needs_hours.is_none_or(|hours| self.has_hours(hours))
            && self.contributions.captured.as_ref().is_none_or(|captured| captured.is_for(declaration.requires))
    }

    fn has_hours(&self, hours: SavedHours) -> bool {
        match hours {
            // Both come from the same comparison with the hours before.
            SavedHours::ContendedTime | SavedHours::GrowingWork => self.contended().is_some(),
            SavedHours::RepeatedWaits => self.contributions.repeated_waits.is_some(),
            SavedHours::SampledHours => self.contributions.sampled_hours.is_some(),
        }
    }

    /// The server, pool, cluster or node that all of the evidence is about. `None` for a scan of one database.
    pub fn whole_server(&self) -> Option<&'s SharedResourceIdentity> {
        self.contributions.whole_server.as_ref()
    }

    /// How long the statements of the last day waited for each other. `None` where nobody keeps the hours.
    pub fn contended(&self) -> Option<&'s ContendedTime> {
        self.base.fields().workload.as_ref()?.contributors.as_ref()?.contended.as_ref()
    }

    /// What many sessions waited for at once just now, and in how many hours before. Empty also where nobody keeps the
    /// hours.
    pub fn repeated_waits(&self) -> &'s [RepeatedWait] {
        self.contributions.repeated_waits.as_deref().unwrap_or_default()
    }

    /// How often each deadlock that was just read came back, and whether an incident tells it. `None` if the deadlocks of
    /// this scan are all that is known.
    pub fn repeated_deadlocks(&self) -> Option<&'s [RepeatedDeadlock]> {
        self.contributions.repeated_deadlocks.as_deref()
    }

    /// The statements that were active for much longer than before, as far as samples say.
    pub fn sampled_hours(&self) -> &'s [SampledHour] {
        self.contributions.sampled_hours.as_deref().unwrap_or_default()
    }

    pub fn is_of_a_saved_hour(&self) -> bool {
        self.contributions.plans_of_day.is_some()
    }

    /// The plans to compare for this query: those of the day for a saved hour, and otherwise its own.
    pub fn plans_to_compare(&self, query: &'s QueryStat) -> &'s [PlanVariant] {
        self.contributions
            .plans_of_day
            .as_ref()
            .and_then(|day| day.get(&query.id))
            .map_or(query.workload_plans(), Vec::as_slice)
    }

    /// Whether this limit is reached soon. `None` also where nobody keeps the hours.
    pub fn soon_full(&self, reading: &LimitReading) -> Option<SoonFull> {
        self.contributions.earlier_levels.as_ref()?.soon_full(reading)
    }

    /// What this scan's engine answers about its own evidence, if it registered a policy.
    pub fn policy(&self) -> Option<&'static EngineAnalysisPolicy> {
        self.policy
    }

    /// How the engine makes an index usable again that no query can use as it is.
    pub fn bring_back(&self, index: &IndexStat) -> Option<Fix> {
        let server = ResolvedServer::open(self.server(), self.engine).ok()?;
        match (self.policy?.modify_existing_index)(&ExistingIndexChange::new(server, index, &[])) {
            ExistingIndexAdvice::Applicable(fix) => Some(fix),
            ExistingIndexAdvice::Refused(_) => None,
        }
    }

    pub fn plan_rules(&self) -> &'static PlanAnalysisPolicy {
        self.policy.map_or(&PlanAnalysisPolicy::DEFAULT, |policy| policy.plan)
    }

    pub fn storage_identities(&self) -> culprit_model::resources::StorageIdentities<'_> {
        culprit_model::resources::StorageIdentities::new(&self.server().database)
    }

    /// Bind source identities and clocks before a composition resolves the scan's owner.
    pub fn check_origins(base: &SnapshotBase, slots: &Contributions) -> Result<()> {
        let config = slots.config_cases.iter().map(|slot| &slot.provenance);
        let corrections = slots.automatic_plan_correction.iter().map(|slot| &slot.provenance);
        let dashboard = slots.dashboard.iter().map(|slot| &slot.provenance);
        let jobs = slots.jobs.iter().map(|section| &section.header.provenance);
        let sections = slots.sections.iter().map(|section| &section.header.provenance);
        if slots.measurements_are_valid()
            && config
                .chain(corrections)
                .chain(dashboard)
                .chain(jobs)
                .chain(sections)
                .all(|origin| Self::matches_origin(base, origin))
        {
            Ok(())
        } else {
            Err(EngineRefusal::InvalidSource.into())
        }
    }

    fn matches_origin(base: &SnapshotBase, origin: &SectionProvenance) -> bool {
        let fields = base.fields();
        origin.engine == fields.server.engine
            && origin.scan_id.as_deref() == Some(fields.id.as_str())
            && origin.database == fields.identity
            && parse_utc_instant(origin.taken_at.as_str()).is_ok_and(|taken_at| {
                parse_utc_instant(fields.taken_at.as_str()).is_ok_and(|scan_time| taken_at == scan_time)
            })
    }

    pub fn base(&self) -> &'s SnapshotBase {
        self.base
    }
    pub fn engine(&self) -> Engine {
        self.engine
    }
    pub fn server(&self) -> &'s ServerInfo {
        &self.base.fields().server
    }
    pub fn environment(&self) -> Environment {
        self.base.fields().environment
    }
    pub fn taken_at(&self) -> &'s UtcInstant {
        &self.base.fields().taken_at
    }

    /// The admitted engine classifies each original statement once. Retaining its position
    /// keeps native observations aligned when earlier catalog queries are excluded.
    pub fn application_queries(&self) -> impl Iterator<Item = (usize, &'s QueryStat)> + '_ {
        let queries = self.base.queries();
        self.application_positions().iter().map(move |&position| (position, &queries[position]))
    }

    /// A pasted plan can select a different grammar for a statement. Reuse this scan's
    /// cached positions for local queries, and fall back to them if a foreign plan was refused.
    pub fn application_query_profile(&self, position: usize, plans: CheckPlans<'_>) -> Option<&'static Profile> {
        let query = self.base.queries().get(position)?;
        let profile = self.engine.spec();
        if let Some(plan) = &query.plan
            && &plan.engine != profile.id
            && let Ok(owner) = plans.roster().resolve(&plan.engine)
        {
            let profile = owner.spec();
            return (!profile.is_monitoring_text(&query.text)).then_some(profile);
        }
        self.application_positions().binary_search(&position).is_ok().then_some(profile)
    }

    fn application_positions(&self) -> &[usize] {
        self.application_positions.get_or_init(|| {
            crate::statement_handle::indexed_app_queries(self.base.queries(), self.engine.spec())
                .map(|(position, _)| position)
                .collect()
        })
    }

    /// Native measurements may be sparse, but every supplied offset must name an
    /// application statement from this scan, even if a check ignores that row.
    pub fn statement_contributions<'a, T>(
        &self,
        contribution: &'a Contributed<BTreeMap<usize, T>>,
    ) -> Result<&'a BTreeMap<usize, T>>
    where
        BTreeMap<usize, T>: EngineOwners<culprit_model::EngineId>,
    {
        let rows = self.contribution(contribution)?;
        let positions = self.application_positions();
        if rows.keys().any(|position| positions.binary_search(position).is_err()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(rows)
    }

    /// A check selected for a specific acquisition may recompute evidence directly
    /// from this scan without accepting the caller's copy of its measurements.
    pub fn require_origin(&self, origin: &SectionProvenance) -> Result<()> {
        if Self::matches_origin(self.base, origin) { Ok(()) } else { Err(EngineRefusal::InvalidSource.into()) }
    }

    /// Reopen an owner projection against the exact admitted scan that supplied its evidence.
    pub fn contribution<'a, T: EngineOwners<culprit_model::EngineId>>(
        &self,
        contribution: &'a Contributed<T>,
    ) -> Result<&'a T> {
        let claims = OwnerVisitor::collect(contribution).map_err(|_| EngineRefusal::InvalidSource)?;
        self.require_origin(&contribution.provenance)?;
        let owner = self.engine.id();
        claims.admit(
            |id| if *id == owner { Ok(()) } else { Err(EngineRefusal::InvalidSource) },
            || EngineRefusal::InvalidSource,
        )?;
        Ok(&contribution.value)
    }

    pub fn config_cases(&self) -> Option<&'s [ConfigCase]> {
        self.contributions.config_cases.as_ref().map(|slot| slot.value.as_slice())
    }

    pub fn automatic_plan_correction(&self) -> Option<bool> {
        self.contributions.automatic_plan_correction.as_ref().map(|slot| slot.value)
    }

    pub fn dashboard_signals(&self) -> Option<&'s [DashboardSignal]> {
        self.contributions.dashboard.as_ref().map(|slot| slot.value.as_slice())
    }

    pub fn jobs(&self) -> Option<&'s JobsSection<JobEntryRow>> {
        self.contributions.jobs.as_ref()
    }

    pub fn sections(&self) -> &'s [GenericSection] {
        &self.contributions.sections
    }
}
