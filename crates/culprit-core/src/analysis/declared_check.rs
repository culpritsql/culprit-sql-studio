//! Attach a registered diagnosis to the admitted scan without interpreting its evidence.
use crate::analysis::checks::{KitCheck, context::CheckContext};
use crate::{CheckEngines, Finding, SnapshotDraft};
use culprit_check_kit::{Check as Diagnosis, CheckDecl};
use culprit_model::SectionProvenance;
use culprit_model::{check_evidence::CheckEvidence, engine_access::EngineAccess, finding::CheckInfo};

type BindDiagnosis = for<'a> fn(SectionProvenance, &'a SnapshotDraft) -> Box<dyn Diagnosis + 'a>;

pub(crate) struct DeclaredScanCheck {
    pub(crate) declaration: fn() -> &'static CheckDecl,
    pub(crate) title: fn() -> String,
    pub(crate) description: fn() -> String,
    pub(crate) sources: &'static [&'static str],
    pub(crate) observed: fn(&SnapshotDraft) -> bool,
    pub(crate) bind: BindDiagnosis,
}

impl DeclaredScanCheck {
    pub(crate) fn for_snapshot<'a>(
        &self,
        snapshot: &'a SnapshotDraft,
    ) -> culprit_model::error::Result<Box<dyn Diagnosis + 'a>> {
        let origin = snapshot.section_origin()?;
        Ok((self.bind)(origin, snapshot))
    }
}

impl KitCheck for DeclaredScanCheck {
    fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        (self.declaration)().info(engines.roster().engines(), (self.title)(), (self.description)())
    }

    fn diagnose(&self, context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
        context.evaluate(self.for_snapshot(context.source.wire())?.as_ref())
    }

    fn evidence_in(&self, snapshot: &SnapshotDraft, engine: EngineAccess) -> CheckEvidence {
        use super::evidence::{Requirement, assess_in};
        assess_in(&[Requirement::ObservedFn(self.observed, self.sources)], snapshot, engine)
    }
}

#[cfg(test)]
mod tests {
    use super::SnapshotDraft;
    use culprit_check_kit::Contributions;
    use culprit_check_kit::Scan;

    #[test]
    fn a_bound_owner_check_cannot_attach_evidence_from_another_scan() {
        let snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/clickhouse-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let pair = snapshot.checked_pair().unwrap();
        let contributions = Contributions::default();
        let scan = Scan::open(pair.base(), owner, &contributions).unwrap();
        let check = &crate::engines::COLUMNAR_HEALTH_CHECK;
        let id = &(check.declaration)().id;
        let engines = crate::CheckEngines::Admitted(&roster);
        let count = crate::analysis::all().iter().filter(|slot| &slot.info_in(engines).id == id).count();
        assert_eq!(count, 1);
        assert!(check.for_snapshot(&snapshot).unwrap().run(&scan).is_ok());

        let mut unrelated = snapshot.clone();
        unrelated.id.push_str("-other");
        assert!(check.for_snapshot(&unrelated).unwrap().run(&scan).is_err());
    }
}
