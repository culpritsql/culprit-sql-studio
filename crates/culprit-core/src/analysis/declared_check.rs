//! Attach a registered diagnosis to the admitted scan without interpreting its evidence.
use crate::{Check, CheckEngines, CheckEvidence, CheckInfo, CheckPlans, EngineAccess, Finding, SnapshotDraft};
use culprit_check_kit::{Check as KitCheck, CheckDecl, Contributions, Scan};
use culprit_model::SectionProvenance;

type BindDiagnosis = for<'a> fn(SectionProvenance, &'a SnapshotDraft) -> Box<dyn KitCheck + 'a>;

pub(crate) struct DeclaredScanCheck {
    pub(crate) declaration: fn() -> &'static CheckDecl,
    pub(crate) title: fn() -> String,
    pub(crate) description: fn() -> String,
    pub(crate) sources: &'static [&'static str],
    pub(crate) observed: fn(&SnapshotDraft) -> bool,
    pub(crate) bind: BindDiagnosis,
}

impl DeclaredScanCheck {
    pub(crate) fn for_scan<'a>(&self, snapshot: &'a SnapshotDraft, scan: &Scan<'_>) -> Box<dyn KitCheck + 'a> {
        let fields = scan.base().fields();
        let origin = SectionProvenance {
            engine: scan.engine().id(),
            scan_id: Some(fields.id.clone()),
            database: fields.identity.clone(),
            taken_at: fields.taken_at.clone(),
        };
        (self.bind)(origin, snapshot)
    }
}

impl Check for DeclaredScanCheck {
    fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        (self.declaration)().info(engines.roster().engines(), (self.title)(), (self.description)())
    }

    fn run_in(&self, snapshot: &SnapshotDraft, engine: EngineAccess, _: CheckPlans<'_>) -> Vec<Finding> {
        let Ok(pair) = snapshot.checked_pair() else { return Vec::new() };
        let contributions = Contributions::default();
        let Ok(scan) = Scan::open(pair.base(), engine.resolved(), &contributions) else { return Vec::new() };
        self.for_scan(snapshot, &scan).run(&scan).unwrap_or_default().into_iter().map(Finding::from).collect()
    }

    fn evidence_in(&self, snapshot: &SnapshotDraft, engine: EngineAccess) -> CheckEvidence {
        use super::evidence::{Requirement, assess_in};
        assess_in(&[Requirement::ObservedFn(self.observed, self.sources)], snapshot, engine)
    }
}
