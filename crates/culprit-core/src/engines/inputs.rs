//! Borrow a saved value with its admitted policy. The saved value retains its wire representation.
use super::roster::{admit_claims, collect_claims};
use super::{ProductDescriptor, ReadUnit, ServerPolicyInput, profile::PlanProfile};
use crate::{
    ConnectionSpec, EngineId, EngineRefusal, Error, Plan, ResolveResult, ResolvedEngine, Result, Roster, ServerInfo,
    dialect::{Dialect, GrammarProfile},
    engines::PlanCostInput,
    t,
};
#[cfg(feature = "telemetry")]
use crate::{Report, Snapshot};

/// Transitional analysis input. Admitted entries supply a resolved handle; only legacy entry
/// methods may construct a saved input. Neither ownership validation nor preparation can
/// downgrade an admitted input. Landing 5 removes this seam and its legacy constructor.
#[derive(Clone, Copy)]
pub struct EngineAccess {
    id: EngineId,
    engine: Option<ResolvedEngine>,
}

impl EngineAccess {
    /// Compatibility constructor for legacy entry methods, checked by dev/check-boundaries.py.
    #[doc(hidden)]
    pub fn for_legacy_entry(id: EngineId) -> Self {
        Self { id, engine: None }
    }

    pub fn admitted(engine: ResolvedEngine) -> Self {
        Self { id: engine.id(), engine: Some(engine) }
    }

    pub fn resolved(self) -> Option<ResolvedEngine> {
        self.engine
    }

    pub fn id(self) -> EngineId {
        self.id
    }

    pub fn profile(self) -> &'static super::Profile {
        match self.engine {
            Some(engine) => engine.spec(),
            None => self.id.spec(),
        }
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.profile().grammar()
    }

    pub fn require_owner(self, id: EngineId) -> Result<()> {
        if let Some(engine) = self.engine {
            require_owner(id, engine)?;
        }
        Ok(())
    }

    /// The legacy pipeline followed a prepare plug-in's new id. The admitted pipeline requires its original owner.
    #[cfg(feature = "telemetry")]
    pub fn after_prepare(&mut self, id: EngineId) -> Result<()> {
        self.require_owner(id)?;
        self.id = id;
        Ok(())
    }

    #[cfg(feature = "telemetry")]
    pub fn refused(self, ability: crate::Ability) -> Error {
        super::refusal_error(self.profile(), ability)
    }
}

#[derive(Clone, Copy)]
pub struct ResolvedServer<'a> {
    wire: &'a ServerInfo,
    engine: ResolvedEngine,
}

impl<'a> ResolvedServer<'a> {
    pub fn open(wire: &'a ServerInfo, engine: ResolvedEngine) -> Result<Self> {
        require_owner(wire.engine, engine)?;
        Ok(Self { wire, engine })
    }

    pub fn wire(&self) -> &'a ServerInfo {
        self.wire
    }

    pub fn engine(&self) -> ResolvedEngine {
        self.engine
    }

    pub fn product_descriptor(&self) -> Option<&'static ProductDescriptor> {
        self.engine.spec().product(&self.wire.product)
    }

    pub fn name(&self) -> &'static str {
        self.product_descriptor().map_or_else(|| self.engine.label(), |product| product.label)
    }

    pub fn server_policy(&self) -> ServerPolicyInput<'a> {
        self.engine.spec().server_policy(self.wire)
    }
}

pub struct ResolvedConnection<'a> {
    wire: &'a ConnectionSpec,
    engine: ResolvedEngine,
}

impl<'a> ResolvedConnection<'a> {
    pub fn open(wire: &'a ConnectionSpec, engine: ResolvedEngine) -> Result<Self> {
        if wire.engine != Some(engine.id()) {
            return Err(invalid_source());
        }
        Ok(Self { wire, engine })
    }

    pub fn wire(&self) -> &'a ConnectionSpec {
        self.wire
    }

    pub fn engine(&self) -> ResolvedEngine {
        self.engine
    }
}

#[cfg(feature = "telemetry")]
#[derive(Clone, Copy)]
pub struct ResolvedSnapshot<'a> {
    wire: &'a Snapshot,
    engine: ResolvedEngine,
    roster: &'a Roster,
}

#[cfg(feature = "telemetry")]
impl<'a> ResolvedSnapshot<'a> {
    pub fn resolve(wire: &'a Snapshot, roster: &'a Roster) -> ResolveResult<Self> {
        let claims = collect_claims(wire)?;
        let engine = roster.resolve(&wire.server.engine)?;
        admit_children(claims, engine.id(), roster)?;
        Ok(Self { wire, engine, roster })
    }

    pub fn open(wire: &'a Snapshot, roster: &'a Roster, engine: ResolvedEngine) -> Result<Self> {
        let claims = collect_claims(wire)?;
        Self::open_collected(wire, roster, engine, claims)
    }

    /// Preflight a saved snapshot before selecting its root to rebase it.
    pub fn check_structure(wire: &Snapshot) -> ResolveResult<()> {
        collect_claims(wire).map(|_| ()).map_err(Into::into)
    }

    /// Replay historically refused attached and retained plan roots before other nested owners.
    pub fn open_prioritizing_plan_owners(
        wire: &'a Snapshot,
        roster: &'a Roster,
        engine: ResolvedEngine,
    ) -> Result<Self> {
        let mut claims = collect_claims(wire)?;
        claims.prioritize(
            wire.queries()
                .iter()
                .flat_map(|query| {
                    query
                        .plan
                        .iter()
                        .chain(query.plan_history.iter().filter_map(|history| history.captured_plan.as_ref()))
                })
                .map(|plan| plan.engine),
        );
        Self::open_collected(wire, roster, engine, claims)
    }

    fn open_collected(
        wire: &'a Snapshot,
        roster: &'a Roster,
        engine: ResolvedEngine,
        claims: culprit_model::engine_owners::OwnerClaims<EngineId>,
    ) -> Result<Self> {
        require_owner(wire.server.engine, engine)?;
        let admitted = roster.resolve(&wire.server.engine).map_err(|_| invalid_source())?;
        if !std::ptr::eq(admitted.spec(), engine.spec()) {
            return Err(invalid_source());
        }
        admit_children(claims, engine.id(), roster)?;
        Ok(Self { wire, engine, roster })
    }

    pub fn wire(&self) -> &'a Snapshot {
        self.wire
    }

    pub fn roster(&self) -> &'a Roster {
        self.roster
    }

    pub fn engine(&self) -> ResolvedEngine {
        self.engine
    }

    pub fn server(&self) -> ResolvedServer<'a> {
        ResolvedServer { wire: &self.wire.server, engine: self.engine }
    }
}

#[cfg(feature = "telemetry")]
pub struct ResolvedReport<'a> {
    wire: &'a Report,
    snapshot: ResolvedSnapshot<'a>,
}

#[cfg(feature = "telemetry")]
impl<'a> ResolvedReport<'a> {
    pub fn resolve(wire: &'a Report, roster: &'a Roster) -> ResolveResult<Self> {
        let claims = collect_claims(wire)?;
        let engine = roster.resolve(&wire.snapshot.server.engine)?;
        admit_children(claims, engine.id(), roster)?;
        Ok(Self { wire, snapshot: ResolvedSnapshot { wire: &wire.snapshot, engine, roster } })
    }

    pub fn wire(&self) -> &'a Report {
        self.wire
    }

    pub fn snapshot(&self) -> &ResolvedSnapshot<'a> {
        &self.snapshot
    }
}

fn admit_children(
    claims: culprit_model::engine_owners::OwnerClaims<EngineId>,
    root: EngineId,
    roster: &Roster,
) -> ResolveResult<()> {
    admit_claims(claims, |id| if *id == root { Ok(()) } else { roster.resolve(id).map(|_| ()) }).map_err(Into::into)
}

#[derive(Clone, Copy)]
pub struct PlanPolicy {
    id: EngineId,
    plan: &'static PlanProfile,
    label: &'static str,
    native_plan_extension: Option<&'static str>,
    preserves_generated_index_name_case: bool,
    requires_docdb_sharding_for_index_catalog: bool,
    grammar: &'static GrammarProfile,
    system_databases: &'static [&'static str],
    products: &'static [ProductDescriptor],
    read_unit: ReadUnit,
    monitoring_relations: &'static [&'static str],
}

impl ResolvedEngine {
    pub fn tables_dataset_proves_statistics_coverage(self) -> bool {
        self.spec().catalog.tables_dataset_proves_statistics_coverage
    }

    pub fn replica_table_write_counters_unavailable(self) -> bool {
        self.spec().reporting.replica_table_write_counters_unavailable
    }

    pub fn plan_policy(self) -> PlanPolicy {
        let profile = self.spec();
        PlanPolicy {
            id: self.id(),
            plan: profile.plan,
            label: profile.label(),
            native_plan_extension: profile.native_plan_extension(),
            preserves_generated_index_name_case: profile.preserves_generated_index_name_case(),
            requires_docdb_sharding_for_index_catalog: profile.requires_docdb_sharding_for_index_catalog(),
            grammar: profile.grammar,
            system_databases: profile.system_databases(),
            products: profile.products(),
            read_unit: profile.reporting.statement_metrics.reads,
            monitoring_relations: profile.unqualified_monitoring_relations(),
        }
    }
}

impl PlanPolicy {
    pub fn id(self) -> EngineId {
        self.id
    }

    pub fn dialect(self) -> &'static dyn Dialect {
        self.plan.dialect
    }

    pub fn label(self) -> &'static str {
        self.label
    }

    pub fn table_dialect(self, kind: Option<&str>) -> &'static dyn Dialect {
        kind.and_then(|kind| {
            self.plan.table_dialects.iter().find(|(name, _)| *name == kind).map(|(_, dialect)| *dialect)
        })
        .unwrap_or(self.dialect())
    }

    pub fn preserves_generated_index_name_case(self) -> bool {
        self.preserves_generated_index_name_case
    }

    pub fn requires_docdb_sharding_for_index_catalog(self) -> bool {
        self.requires_docdb_sharding_for_index_catalog
    }

    pub fn native_plan_extension(self) -> Option<&'static str> {
        self.native_plan_extension
    }

    pub fn supports_plan_trigger_timings(self) -> bool {
        self.plan.supports_plan_trigger_timings
    }

    pub fn plan_omits_filter_predicates(self) -> bool {
        self.plan.plan_omits_filter_predicates
    }

    pub fn supports_memory_grant_feedback(self) -> bool {
        self.plan.supports_memory_grant_feedback
    }

    pub fn redact_database_qualifiers(self) -> bool {
        self.plan.redact_database_qualifiers
    }

    pub fn preserve_subplan_references(self) -> bool {
        self.plan.preserve_subplan_references
    }

    pub fn redact_function_to_two_parts(self) -> bool {
        self.plan.redact_function_to_two_parts
    }

    pub fn redact_parameter_type_schema(self) -> bool {
        self.plan.redact_parameter_type_schema
    }

    pub fn redact_xml_plan(self) -> bool {
        self.plan.redact_xml_plan
    }

    pub fn plan_work_threshold(self, input: PlanCostInput<'_>) -> Option<f64> {
        self.plan.plan_work_threshold(input)
    }

    pub fn has_uncosted_plan_sort_and_temp_steps(self) -> bool {
        self.plan.has_uncosted_plan_sort_and_temp_steps
    }

    pub fn infer_unqualified_catalog_objects(self) -> bool {
        self.plan.infer_unqualified_catalog_objects
    }

    pub fn date_cast_index_use(self) -> super::DateCastIndexUse {
        self.plan.date_cast_index_use
    }

    pub fn parallel_worker_rows(self) -> Option<super::ParallelWorkerRows> {
        self.plan.parallel_worker_rows
    }

    pub fn label_for_saved_flavor(self, flavor: Option<&str>) -> &'static str {
        self.plan.label_for_saved_flavor(flavor, self.label)
    }

    pub fn coverage_wording(self) -> super::PlanCoverageWording {
        self.plan.coverage_wording
    }

    pub fn nested_loop_conditions_support_cross_join_inference(self) -> bool {
        self.plan.nested_loop_conditions_support_cross_join_inference
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.grammar
    }

    pub fn system_databases(self) -> &'static [&'static str] {
        self.system_databases
    }

    pub fn products(self) -> &'static [ProductDescriptor] {
        self.products
    }

    pub fn monitoring_relations(self) -> &'static [&'static str] {
        self.monitoring_relations
    }

    pub fn read_unit(self) -> ReadUnit {
        self.read_unit
    }
}

#[derive(Clone, Copy)]
pub struct PlanView<'a> {
    wire: &'a Plan,
    policy: PlanPolicy,
}

impl<'a> PlanView<'a> {
    pub fn resolve(wire: &'a Plan, roster: &Roster) -> ResolveResult<Self> {
        let claims = Self::collect_plan_claims(wire)?;
        let engine = roster.resolve(&wire.engine)?;
        admit_children(claims, engine.id(), roster)?;
        Ok(Self { wire, policy: engine.plan_policy() })
    }

    /// Reopen structurally valid evidence under its root policy. Use resolve to admit nested owners.
    pub fn open(wire: &'a Plan, policy: PlanPolicy) -> Result<Self> {
        Self::collect_plan_claims(wire)?;
        if wire.engine != policy.id() {
            return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
        }
        Ok(Self { wire, policy })
    }

    fn collect_plan_claims(wire: &Plan) -> ResolveResult<culprit_model::engine_owners::OwnerClaims<EngineId>> {
        use culprit_model::engine_owners::MAX_OWNER_DEPTH;
        if !wire.fits_owner_operator_budget(MAX_OWNER_DEPTH - 1) {
            return Err(EngineRefusal::DepthLimit);
        }
        collect_claims(wire).map_err(Into::into)
    }

    pub fn wire(&self) -> &'a Plan {
        self.wire
    }

    pub fn id(&self) -> EngineId {
        self.policy.id()
    }

    pub fn policy(&self) -> PlanPolicy {
        self.policy
    }
}

fn require_owner(id: EngineId, engine: ResolvedEngine) -> Result<()> {
    if id != engine.id() {
        return Err(invalid_source());
    }
    Ok(())
}

pub(super) fn invalid_source() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(all(test, feature = "telemetry"))]
mod tests {
    use super::*;
    use crate::{BaselinePurpose, BaselineReference, Engine, ReportEvidence, ScanReference};

    #[test]
    fn admitted_access_keeps_its_owner_and_profile_after_prepare() {
        let roster = Roster::new([Engine::Sqlite]).unwrap();
        let engine = roster.resolve(&Engine::Sqlite).unwrap();
        let mut access = EngineAccess::admitted(engine);
        assert!(access.after_prepare(Engine::Postgres).is_err());
        assert_eq!(access.id(), Engine::Sqlite);
        access.after_prepare(Engine::Sqlite).unwrap();
        assert!(std::ptr::eq(access.resolved().unwrap().spec(), engine.spec()));
    }

    #[test]
    fn report_pair_checks_the_wire_identity_and_uses_its_roster() {
        let report: Report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let full = crate::builtin_roster();
        let pg = Roster::new([Engine::Postgres]).unwrap();
        let sqlite = Roster::new([Engine::Sqlite]).unwrap();
        let view = ResolvedReport::resolve(&report, &full).unwrap();
        assert_eq!(view.snapshot().server().engine().id(), report.snapshot.server.engine);
        assert!(std::ptr::eq(view.wire(), &report));
        assert!(std::ptr::eq(view.snapshot().roster(), &full));
        assert_eq!(view.snapshot().server().name(), report.snapshot.server.name());
        assert!(report.locked.iter().any(|locked| locked.check.engines.len() > 1));
        assert!(ResolvedReport::resolve(&report, &pg).is_ok());
        assert_eq!(
            ResolvedReport::resolve(&report, &sqlite).err(),
            Some(EngineRefusal::UnknownEngine { tag: "postgres".into() })
        );
        let other = sqlite.resolve(&Engine::Sqlite).unwrap();
        assert!(ResolvedSnapshot::open(&report.snapshot, &pg, other).is_err());
        assert!(ResolvedServer::open(&report.snapshot.server, other).is_err());
    }

    #[test]
    fn report_admission_checks_every_snapshot_and_provenance_baseline() {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
        let mysql: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
        let roster = Roster::new([Engine::Sqlite]).unwrap();
        let refusal = roster.resolve(&Engine::Mysql).unwrap_err();
        report.evidence = Some(ReportEvidence {
            input: Box::new(report.snapshot.clone()),
            collected: None,
            recorded_changes: vec![],
        });
        assert!(ResolvedReport::resolve(&report, &roster).is_ok());

        let mut prepared = report.clone();
        prepared.snapshot.identity = Some(mysql.database_identity());
        assert_eq!(ResolvedReport::resolve(&prepared, &roster).err(), Some(crate::EngineRefusal::InvalidSource));
        let mut retained = report.clone();
        *retained.evidence.as_mut().unwrap().input = mysql.clone();
        let mut collected = report.clone();
        collected.evidence.as_mut().unwrap().collected = Some(Box::new(mysql.clone()));
        report.provenance.as_mut().unwrap().baselines.push(BaselineReference {
            purpose: BaselinePurpose::WorkloadTrend,
            scan: ScanReference::of(&mysql),
            measurement: None,
        });

        for (location, candidate) in
            [("retained input", retained), ("collected copy", collected), ("provenance baseline", report)]
        {
            assert_eq!(ResolvedReport::resolve(&candidate, &roster).err(), Some(refusal.clone()), "{location}");
        }
    }
}
