//! Borrow a saved value with its admitted policy. The saved value retains its wire representation.
use culprit_model::roster::{admit_claims, collect_claims};
use std::borrow::Borrow;

use crate::{Report, SnapshotDraft as Snapshot};
use culprit_model::ResolvedServer;
use culprit_model::{
    EngineId, ResolveResult, ResolvedEngine, Roster,
    error::{Error, Result},
    t,
};
use culprit_protocol::connection::ConnectionSpec;

pub type PlanView<'a> = culprit_model::engine_access::PlanView<'a, culprit_portable_roster::AnyNativePlan>;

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
    policies: &'a culprit_check_kit::engine_policy::AnalysisPolicies,
}

impl<'a> ResolvedSnapshot<'a> {
    pub fn resolve(wire: &'a Snapshot, roster: &'a Roster) -> ResolveResult<Self> {
        let claims = collect_claims(wire)?;
        let engine = roster.resolve(&wire.server.engine)?;
        admit_children(claims, engine.id(), roster)?;
        Ok(Self { wire, engine, roster, policies: crate::engines::builtin_analysis_policies() })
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
        Ok(Self { wire, engine, roster, policies: crate::engines::builtin_analysis_policies() })
    }

    /// Supply a custom open policy registry (for example, adding an out-of-tree engine) without editing Core.
    pub fn with_policies(mut self, policies: &'a culprit_check_kit::engine_policy::AnalysisPolicies) -> Self {
        self.policies = policies;
        self
    }

    pub fn policies(&self) -> &'a culprit_check_kit::engine_policy::AnalysisPolicies {
        self.policies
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

    pub(crate) fn access(&self) -> culprit_model::engine_access::EngineAccess {
        culprit_model::engine_access::EngineAccess::admitted(self.engine)
    }

    pub(crate) fn plans(&self) -> culprit_model::engine_access::CheckPlans<'a> {
        culprit_model::engine_access::CheckPlans::new(self.roster)
    }

    pub fn server(&self) -> ResolvedServer<'a> {
        ResolvedServer::open(&self.wire.server, self.engine).expect("snapshot admission checked the server owner")
    }
}

#[derive(Clone, Copy)]
pub struct ResolvedReport<'a> {
    wire: &'a Report,
    snapshot: ResolvedSnapshot<'a>,
}

impl<'a> ResolvedReport<'a> {
    pub fn resolve(wire: &'a Report, roster: &'a Roster) -> ResolveResult<Self> {
        let claims = collect_claims(wire)?;
        let engine = roster.resolve(&wire.snapshot.server.engine)?;
        admit_children(claims, engine.id(), roster)?;
        if wire.findings.iter().any(|finding| finding.validate_messages().is_err()) {
            return Err(culprit_model::EngineRefusal::InvalidSource);
        }
        Ok(Self {
            wire,
            snapshot: ResolvedSnapshot {
                wire: &wire.snapshot,
                engine,
                roster,
                policies: crate::engines::builtin_analysis_policies(),
            },
        })
    }

    /// Supply a custom open policy registry (for example, adding an out-of-tree engine) without editing Core.
    pub fn with_policies(mut self, policies: &'a culprit_check_kit::engine_policy::AnalysisPolicies) -> Self {
        self.snapshot.policies = policies;
        self
    }

    pub fn policies(&self) -> &'a culprit_check_kit::engine_policy::AnalysisPolicies {
        self.snapshot.policies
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
    use super::{Report, ResolvedReport, ResolvedServer, ResolvedSnapshot, Snapshot};
    use crate::ReportEvidence;
    use culprit_model::engine_access::EngineAccess;
    use culprit_model::{
        EngineRefusal,
        identity::{BaselinePurpose, BaselineReference, ScanReference},
    };

    #[test]
    fn admitted_access_keeps_its_owner_and_profile_after_prepare() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let engine = roster.resolve(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        let mut access = EngineAccess::admitted(engine);
        assert!(access.after_prepare(culprit_portable_roster::engine_ids::POSTGRES).is_err());
        assert_eq!(access.id(), culprit_portable_roster::engine_ids::SQLITE);
        access.after_prepare(culprit_portable_roster::engine_ids::SQLITE).unwrap();
        assert!(std::ptr::eq(access.resolved().spec(), engine.spec()));
    }

    #[test]
    fn report_pair_checks_the_wire_identity_and_uses_its_roster() {
        let report: Report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let full = culprit_portable_roster::builtin_roster();
        let pg = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
        let sqlite = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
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
        let other = sqlite.resolve(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        assert!(ResolvedSnapshot::open(&report.snapshot, &pg, other).is_err());
        assert!(ResolvedServer::open(&report.snapshot.server, other).is_err());
    }

    #[test]
    fn report_admission_checks_every_snapshot_and_provenance_baseline() {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
        let mysql: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let refusal = roster.resolve(&culprit_portable_roster::engine_ids::MYSQL).unwrap_err();
        report.evidence = Some(ReportEvidence {
            input: Box::new(report.snapshot.clone()),
            collected: None,
            recorded_changes: vec![],
        });
        assert!(ResolvedReport::resolve(&report, &roster).is_ok());

        let mut prepared = report.clone();
        prepared.snapshot.identity = Some(mysql.database_identity());
        assert_eq!(
            ResolvedReport::resolve(&prepared, &roster).err(),
            Some(culprit_model::EngineRefusal::InvalidSource)
        );
        let mut retained = report.clone();
        *retained.evidence.as_mut().unwrap().input = mysql.clone();
        let mut collected = report.clone();
        collected.evidence.as_mut().unwrap().collected = Some(Box::new(mysql.clone()));
        report.provenance.as_mut().unwrap().baselines.push(BaselineReference {
            purpose: BaselinePurpose::WorkloadTrend,
            scan: ScanReference::from(&mysql),
            measurement: None,
            redaction_stamps: None,
        });

        for (location, candidate) in
            [("retained input", retained), ("collected copy", collected), ("provenance baseline", report)]
        {
            assert_eq!(ResolvedReport::resolve(&candidate, &roster).err(), Some(refusal.clone()), "{location}");
        }
    }

    #[test]
    fn tampered_saved_finding_with_orphaned_recorded_messages_is_refused_on_read_r44b_h9() {
        use culprit_model::i18n::{Message, MessageValue};

        let report: Report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let base_finding = report.findings[0].clone();

        // 1. Orphaned fix_summary with fix = None
        let mut orphaned_fix = base_finding.clone();
        orphaned_fix.fix = None;
        orphaned_fix.facts.base.messages.fix_summary = Some(Message::from("CANARY_FIX_999"));
        let json_fix = serde_json::to_string(&orphaned_fix).unwrap();
        assert!(
            serde_json::from_str::<crate::Finding>(&json_fix).is_err(),
            "deserializing finding with orphaned fix_summary must fail"
        );
        let mut bad_report = report.clone();
        bad_report.findings[0] = orphaned_fix;
        assert_eq!(ResolvedReport::resolve(&bad_report, &roster).err(), Some(EngineRefusal::InvalidSource));

        // 2. Out-of-bounds recorded verify message
        let mut oob_verify = base_finding.clone();
        oob_verify.verify.clear();
        oob_verify.facts.base.messages.verify = vec![Message::from("CANARY_VERIFY_999")];
        let json_verify = serde_json::to_string(&oob_verify).unwrap();
        assert!(
            serde_json::from_str::<crate::Finding>(&json_verify).is_err(),
            "deserializing finding with out-of-bounds verify message must fail"
        );
        let mut bad_report = report.clone();
        bad_report.findings[0] = oob_verify;
        assert_eq!(ResolvedReport::resolve(&bad_report, &roster).err(), Some(EngineRefusal::InvalidSource));

        // 3. Out-of-bounds recorded metric_texts entry
        let mut oob_metric = base_finding.clone();
        oob_metric.facts.base.messages.metric_texts.insert(999, MessageValue::Text("CANARY_METRIC_999".into()));
        let json_metric = serde_json::to_string(&oob_metric).unwrap();
        assert!(
            serde_json::from_str::<crate::Finding>(&json_metric).is_err(),
            "deserializing finding with out-of-bounds metric_texts must fail"
        );
        let mut bad_report = report.clone();
        bad_report.findings[0] = oob_metric;
        assert_eq!(ResolvedReport::resolve(&bad_report, &roster).err(), Some(EngineRefusal::InvalidSource));

        // 4. Recorded metric_texts targeting a metric that has no text field
        let mut textless_metric = base_finding;
        textless_metric.metrics = vec![culprit_model::Metric::new("Count", 1.0, culprit_model::Unit::Count)];
        textless_metric.facts.base.messages.metric_texts.insert(0, MessageValue::Text("CANARY_TEXTLESS_999".into()));
        let json_textless = serde_json::to_string(&textless_metric).unwrap();
        assert!(
            serde_json::from_str::<crate::Finding>(&json_textless).is_err(),
            "deserializing finding with metric_texts for textless metric must fail"
        );
    }
}
