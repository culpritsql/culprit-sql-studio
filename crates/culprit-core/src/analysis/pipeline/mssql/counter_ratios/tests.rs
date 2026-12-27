use crate::SnapshotDraft as Snapshot;
use crate::{EngineReportKind, test_support::own_report};
use culprit_mssql::{own_reports::MssqlReportKind, test_support::counter_ratios::sample};

#[test]
fn invalid_raw_carrier_is_withheld_with_a_visible_source_problem_by_the_shared_pipeline() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let mut point = sample();
    point.ratios[0].base = Some("unobserved-forged-reference".into());
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![point]);
    let report = {
        let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(own_report(&report.sections, EngineReportKind::Mssql(MssqlReportKind::CounterRatios)).is_none());
    assert!(
        report.snapshot.source_problem(&[culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id]).is_some()
    );
}
