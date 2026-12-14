//! Bind the columnar health diagnosis to the original observation set.

use super::context::CheckContext;
use crate::analysis::evidence::Requirement;
use crate::{Finding, SnapshotDraft};
use culprit_check_kit::Check;
use culprit_clickhouse_knowledge::health::{self, check::DECLARATION};
use culprit_model::{Result, finding::CheckInfo};

fn columnar_health_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    DECLARATION.info(engines.roster().engines(), health::title(), health::description())
}

check!(ColumnarHealthCheck: columnar_health_info, kit = run,
    evidence = &[Requirement::ObservedFn(|snapshot| snapshot.clickhouse_observations().next().is_some(), health::check::SOURCES)],
);

fn bind(snapshot: &SnapshotDraft) -> Result<impl Check + '_> {
    Ok(health::check::bind(snapshot.section_origin()?, snapshot.clickhouse_observations().collect()))
}

fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    context.evaluate(&bind(context.source.wire())?)
}

#[cfg(test)]
mod tests {
    use super::SnapshotDraft;
    use culprit_check_kit::{Check, Contributions, Scan};

    #[test]
    fn a_bound_owner_check_cannot_attach_evidence_from_another_scan() {
        let snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../../../fixtures/clickhouse-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let pair = snapshot.checked_pair().unwrap();
        let contributions = Contributions::default();
        let scan = Scan::open(pair.base(), owner, &contributions).unwrap();
        let check = super::bind(&snapshot).unwrap();
        let id = &check.declaration().id;
        let engines = crate::CheckEngines::Admitted(&roster);
        let count = crate::analysis::all().iter().filter(|slot| &slot.info_in(engines).id == id).count();
        assert_eq!(count, 1);
        assert!(check.run(&scan).is_ok());

        let mut unrelated = snapshot.clone();
        unrelated.id.push_str("-other");
        assert!(super::bind(&unrelated).unwrap().run(&scan).is_err());
    }
}
