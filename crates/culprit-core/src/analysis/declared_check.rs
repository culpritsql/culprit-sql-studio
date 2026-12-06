//! Attach a registered diagnosis to the admitted scan without interpreting its evidence.
use crate::analysis::checks::KitCheck;
use crate::{CheckEngines, CheckEvidence, CheckInfo, EngineAccess, Finding, ResolvedSnapshot, SnapshotDraft};
use culprit_check_kit::{Check as Diagnosis, CheckDecl, Scan};
use culprit_model::{SectionProvenance, UtcInstant};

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
    pub(crate) fn for_snapshot<'a>(&self, snapshot: &'a SnapshotDraft) -> crate::Result<Box<dyn Diagnosis + 'a>> {
        let origin = SectionProvenance {
            engine: snapshot.server.engine.clone(),
            scan_id: Some(snapshot.id.clone()),
            database: snapshot.identity.clone(),
            taken_at: UtcInstant::parse(&snapshot.taken_at)?,
        };
        Ok((self.bind)(origin, snapshot))
    }
}

impl KitCheck for DeclaredScanCheck {
    fn info_in(&self, engines: CheckEngines<'_>) -> CheckInfo {
        (self.declaration)().info(engines.roster().engines(), (self.title)(), (self.description)())
    }

    fn run(&self, source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
        let bound = self.for_snapshot(source.wire())?;
        Ok(culprit_checks::analyze(scan, source.roster(), &[bound.as_ref()])?.into_iter().map(Finding::from).collect())
    }

    fn evidence_in(&self, snapshot: &SnapshotDraft, engine: EngineAccess) -> CheckEvidence {
        use super::evidence::{Requirement, assess_in};
        assess_in(&[Requirement::ObservedFn(self.observed, self.sources)], snapshot, engine)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BindDiagnosis, CheckDecl, CheckEngines, CheckEvidence, CheckInfo, DeclaredScanCheck, Diagnosis, EngineAccess,
        Finding, KitCheck, ResolvedSnapshot, Scan, SectionProvenance, SnapshotDraft, UtcInstant,
    };
    use culprit_check_kit::Contributions;

    #[test]
    fn a_bound_owner_check_cannot_attach_evidence_from_another_scan() {
        let snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/clickhouse-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let pair = snapshot.checked_pair().unwrap();
        let contributions = Contributions::default();
        let scan = Scan::open(pair.base(), owner, &contributions).unwrap();
        let spec = crate::native_spec(owner);
        let bound = spec.bind_scan_checks(&snapshot).unwrap();
        assert_eq!(bound.len(), 1);
        assert!(bound[0].run(&scan).is_ok());

        let mut unrelated = snapshot.clone();
        unrelated.id.push_str("-other");
        let bound = spec.bind_scan_checks(&unrelated).unwrap();
        assert!(bound[0].run(&scan).is_err());
    }
}
