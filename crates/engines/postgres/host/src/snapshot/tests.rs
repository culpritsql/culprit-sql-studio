use super::bind;
use culprit_core::{
    SnapshotDraft,
    facts::{EngineFact, PostgresFact},
};
use culprit_model::{SnapshotBase, snapshot_options::SnapshotOptions};
use culprit_portable_roster::engine_ids;

#[test]
fn postgres_acquisition_keeps_native_scan_order_and_checks_the_owner() {
    use culprit_postgres_knowledge::{
        maintenance::FreezeAge,
        scan::{PostgresAcquisition, PostgresScan, ScanOperations},
    };
    let fixture: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
    let mut fields = fixture.checked_pair().unwrap().base().clone().into_fields();
    fields.workload = None;
    let base = SnapshotBase::assemble(fields, Default::default()).unwrap();
    let input = || {
        PostgresAcquisition::new(
            base.clone(),
            Default::default(),
            None,
            ScanOperations {
                freeze_ages: vec![FreezeAge { subject: "synthetic".into(), age: 100.0, freeze_max_age: Some(1000.0) }],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let acquire = || {
        bind(
            PostgresScan { input: input(), workload: None, pressure: None, unencrypted_sessions: None, jobs: None },
            &SnapshotOptions::default(),
        )
        .unwrap()
    };
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let admitted = acquire().compose(roster.require(&engine_ids::POSTGRES).unwrap(), &roster).unwrap();
    assert_eq!(
        admitted.observations.iter().map(|observation| observation.source.as_str()).collect::<Vec<_>>(),
        [culprit_model::coverage::sources::INDEXES, culprit_postgres_knowledge::scan_sources::MULTIXACTS.name]
    );
    let Some(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))) = admitted.observations[1].body.engine_fact()
    else {
        panic!("the second observation is the age of the MultiXacts")
    };
    assert_eq!(age.subject, "synthetic");
    let other = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
    assert!(acquire().compose(other.require(&engine_ids::YUGABYTE).unwrap(), &other).is_err());
}
