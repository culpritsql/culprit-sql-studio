use crate::{SnapshotDraft, analysis::checks::context::CheckContext};
use culprit_check_kit::{Contributions, Scan};

#[test]
fn a_bound_owner_check_cannot_attach_evidence_from_another_scan() {
    let snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/clickhouse-demo.json")).unwrap();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let contributions = Contributions::default();
    let policies = crate::engines::builtin_analysis_policies();
    let pair = snapshot.checked_pair().unwrap();
    let scan = Scan::open(pair.base(), owner, &contributions, policies).unwrap();
    let context = CheckContext::new(crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap(), &scan).unwrap();
    let checks = super::bound(&context).unwrap();
    assert!(!checks.is_empty());
    assert!(checks.iter().all(|check| check.run(&scan).is_ok()));

    let mut unrelated = snapshot.clone();
    unrelated.id.push_str("-other");
    let pair = unrelated.checked_pair().unwrap();
    let other = Scan::open(pair.base(), owner, &contributions, policies).unwrap();
    assert!(checks.iter().all(|check| check.run(&other).is_err()));
}
