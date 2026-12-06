//! Borrow a saved value with its admitted policy. The saved value retains its wire representation.
use culprit_model::roster::{admit_claims, collect_claims};
use std::borrow::Borrow;

use crate::{
    ConnectionSpec, EngineId, Error, Plan, PlanPolicy, ResolveResult, ResolvedEngine, Result, Roster,
    dialect::GrammarProfile, t,
};
use crate::{Report, ResolvedServer, SnapshotDraft as Snapshot};

/// The admitted engine policy for a check and its helpers.
#[derive(Clone, Copy)]
pub struct EngineAccess {
    engine: ResolvedEngine,
}

impl EngineAccess {
    pub fn admitted(engine: ResolvedEngine) -> Self {
        Self { engine }
    }

    pub fn resolved(self) -> ResolvedEngine {
        self.engine
    }

    pub fn id(self) -> EngineId {
        self.engine.id()
    }

    pub fn profile(self) -> &'static super::Profile {
        self.engine.spec()
    }

    pub fn grammar(self) -> &'static GrammarProfile {
        self.engine.grammar()
    }

    pub fn require_owner(self, id: impl Borrow<EngineId>) -> Result<()> {
        require_owner(id, self.engine)
    }

    /// Preparation must preserve the admitted snapshot owner.
    pub fn after_prepare(&mut self, id: impl Borrow<EngineId>) -> Result<()> {
        self.require_owner(id)
    }

    pub fn refused(self, ability: crate::Ability) -> Error {
        self.engine.refused(ability)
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

#[derive(Clone, Copy)]
pub struct ResolvedSnapshot<'a> {
    wire: &'a Snapshot,
    engine: ResolvedEngine,
    roster: &'a Roster,
}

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
                .map(|plan| plan.engine.clone()),
        );
        Self::open_collected(wire, roster, engine, claims)
    }

    fn open_collected(
        wire: &'a Snapshot,
        roster: &'a Roster,
        engine: ResolvedEngine,
        claims: culprit_model::engine_owners::OwnerClaims<EngineId>,
    ) -> Result<Self> {
        require_owner(&wire.server.engine, engine)?;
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
        ResolvedServer::open(&self.wire.server, self.engine).expect("snapshot admission checked the server owner")
    }
}

pub struct ResolvedReport<'a> {
    wire: &'a Report,
    snapshot: ResolvedSnapshot<'a>,
}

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
pub struct PlanView<'a> {
    wire: &'a Plan,
    policy: PlanPolicy,
    native_owners: [Option<ResolvedEngine>; 6],
}

impl<'a> PlanView<'a> {
    pub fn resolve(wire: &'a Plan, roster: &Roster) -> ResolveResult<Self> {
        let claims = Self::collect_plan_claims(wire)?;
        let engine = roster.resolve(&wire.engine)?;
        let mut native_owners = [None; 6];
        let mut count = 0;
        admit_claims(claims, |id| {
            if *id != engine.id() {
                let owner = roster.resolve(id)?;
                if !native_owners[..count].contains(&Some(owner)) {
                    let Some(slot) = native_owners.get_mut(count) else {
                        return Err(crate::EngineRefusal::InvalidSource);
                    };
                    *slot = Some(owner);
                    count += 1;
                }
            }
            Ok(())
        })?;
        Ok(Self { wire, policy: engine.plan_policy(), native_owners })
    }

    /// Reopen structurally valid evidence under its root policy. Use resolve to admit nested owners.
    pub fn open(wire: &'a Plan, policy: PlanPolicy) -> Result<Self> {
        Self::collect_plan_claims(wire)?;
        if wire.engine != policy.id() {
            return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
        }
        Ok(Self { wire, policy, native_owners: [None; 6] })
    }

    /// Only native owners attested by this view can supply a second plan policy.
    pub fn admitted_policy(&self, id: EngineId) -> Option<PlanPolicy> {
        if self.policy.id() == id {
            Some(self.policy)
        } else {
            self.native_owners.iter().flatten().find(|owner| owner.id() == id).map(|owner| owner.plan_policy())
        }
    }

    fn collect_plan_claims(wire: &Plan) -> ResolveResult<culprit_model::engine_owners::OwnerClaims<EngineId>> {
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

fn require_owner(id: impl Borrow<EngineId>, engine: ResolvedEngine) -> Result<()> {
    if id.borrow() != &engine.id() {
        return Err(invalid_source());
    }
    Ok(())
}

pub(super) fn invalid_source() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(test)]
mod tests {
    use super::{
        Borrow, ConnectionSpec, EngineAccess, EngineId, Error, GrammarProfile, PlanPolicy, PlanView, Report,
        ResolveResult, ResolvedConnection, ResolvedEngine, ResolvedReport, ResolvedServer, ResolvedSnapshot, Result,
        Roster, Snapshot, admit_children, admit_claims, collect_claims, invalid_source, require_owner, t,
    };
    use crate::{BaselinePurpose, BaselineReference, EngineRefusal, ReportEvidence, ScanReference};

    #[test]
    fn admitted_access_keeps_its_owner_and_profile_after_prepare() {
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        let engine = roster.resolve(&crate::engine_ids::SQLITE).unwrap();
        let mut access = EngineAccess::admitted(engine);
        assert!(access.after_prepare(crate::engine_ids::POSTGRES).is_err());
        assert_eq!(access.id(), crate::engine_ids::SQLITE);
        access.after_prepare(crate::engine_ids::SQLITE).unwrap();
        assert!(std::ptr::eq(access.resolved().spec(), engine.spec()));
    }

    #[test]
    fn report_pair_checks_the_wire_identity_and_uses_its_roster() {
        let report: Report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let full = culprit_portable_roster::builtin_roster();
        let pg = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let sqlite = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        let view = ResolvedReport::resolve(&report, &full).unwrap();
        assert_eq!(view.snapshot().server().engine().id(), report.snapshot.server.engine);
        assert!(std::ptr::eq(view.wire(), &report));
        assert!(std::ptr::eq(view.snapshot().roster(), &full));
        assert_eq!(view.snapshot().server().name(), "PostgreSQL");
        assert!(report.locked.iter().any(|locked| locked.check.engines.len() > 1));
        assert!(ResolvedReport::resolve(&report, &pg).is_ok());
        assert_eq!(
            ResolvedReport::resolve(&report, &sqlite).err(),
            Some(EngineRefusal::UnknownEngine { tag: "postgres".into() })
        );
        let other = sqlite.resolve(&crate::engine_ids::SQLITE).unwrap();
        assert!(ResolvedSnapshot::open(&report.snapshot, &pg, other).is_err());
        assert!(ResolvedServer::open(&report.snapshot.server, other).is_err());
    }

    #[test]
    fn report_admission_checks_every_snapshot_and_provenance_baseline() {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
        let mysql: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        let refusal = roster.resolve(&crate::engine_ids::MYSQL).unwrap_err();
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
            scan: ScanReference::from(&mysql),
            measurement: None,
        });

        for (location, candidate) in
            [("retained input", retained), ("collected copy", collected), ("provenance baseline", report)]
        {
            assert_eq!(ResolvedReport::resolve(&candidate, &roster).err(), Some(refusal.clone()), "{location}");
        }
    }
}
