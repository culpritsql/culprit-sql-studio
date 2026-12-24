use crate::{Report, ReportEvidence, ResolvedSnapshot, SnapshotDraft as Snapshot, engines::ResolvedReport};
use culprit_model::lookup_observer::observe;
use culprit_model::{EngineRefusal, ValueAdmissionError, error::Error};

fn sqlite() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap()
}

fn mysql() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap()
}

fn sqlite_report_with_evidence() -> Report {
    let mut report: Report =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
    report.evidence = Some(ReportEvidence {
        input: Box::new(report.snapshot.clone()),
        collected: Some(Box::new(report.snapshot.clone())),
        recorded_changes: vec![],
    });
    report
}

#[test]
fn snapshot_admission_checks_identity_under_a_roster_with_both_owners() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot = sqlite();
    let sqlite_owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
    snapshot.identity = Some(snapshot.database_identity());

    assert!(ResolvedSnapshot::resolve(&snapshot, &roster).is_ok());
    assert!(ResolvedSnapshot::open(&snapshot, &roster, sqlite_owner).is_ok());

    snapshot.identity.as_mut().unwrap().engine = culprit_portable_roster::engine_ids::MYSQL;
    assert_eq!(ResolvedSnapshot::resolve(&snapshot, &roster).err(), Some(EngineRefusal::InvalidSource));
    let refusal = ResolvedSnapshot::open(&snapshot, &roster, sqlite_owner).err().unwrap();
    let invalid_source: Error = EngineRefusal::InvalidSource.into();
    assert_eq!((refusal.code, refusal.message), (invalid_source.code, invalid_source.message));

    let mysql_only = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    assert_eq!(ResolvedSnapshot::resolve(&snapshot, &mysql_only).err(), Some(EngineRefusal::InvalidSource));
    assert_eq!(mysql_only.admit_value(&snapshot), Err(ValueAdmissionError::InvalidValue));
}

#[test]
fn snapshot_admission_rejects_an_identity_for_a_different_database_of_the_same_engine() {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let owner = full.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let excluding = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    assert!(ResolvedSnapshot::open(&snapshot, &full, owner).is_ok());
    assert_eq!(ResolvedSnapshot::resolve(&snapshot, &excluding).err(), excluding.resolve(&owner.id()).err());

    snapshot.identity.as_mut().unwrap().database.push_str("-other");
    let expected = serde_json::to_value(Error::from(EngineRefusal::InvalidSource)).unwrap();
    for roster in [&full, &excluding] {
        assert_eq!(observe(|| roster.admit_value(&snapshot)), (Err(ValueAdmissionError::InvalidValue), 0, 0));
        assert_eq!(
            observe(|| ResolvedSnapshot::resolve(&snapshot, roster).err()),
            (Some(EngineRefusal::InvalidSource), 0, 0)
        );
        let (error, roster_calls, native_calls) = observe(|| ResolvedSnapshot::open(&snapshot, roster, owner).err());
        assert_eq!(
            (serde_json::to_value(error.unwrap()).unwrap(), roster_calls, native_calls),
            (expected.clone(), 0, 0)
        );
    }
}

#[test]
fn report_admission_applies_identity_rule_to_each_snapshot_root() {
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ])
    .unwrap();
    let mut report = sqlite_report_with_evidence();
    let mysql = mysql();
    assert!(ResolvedReport::resolve(&report, &roster).is_ok());

    let mut prepared = report.clone();
    prepared.snapshot.identity = Some(mysql.database_identity());
    let mut retained = report.clone();
    retained.evidence.as_mut().unwrap().input.identity = Some(mysql.database_identity());
    report.evidence.as_mut().unwrap().collected.as_mut().unwrap().identity = Some(mysql.database_identity());
    for candidate in [prepared, retained, report] {
        assert_eq!(ResolvedReport::resolve(&candidate, &roster).err(), Some(EngineRefusal::InvalidSource));
    }
}

#[test]
fn report_admission_checks_snapshot_and_section_identity_before_policy() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let mut report = sqlite_report_with_evidence();
    report
        .sections
        .contribute(culprit_model::GenericSection {
            header: culprit_model::SectionHeader {
                id: culprit_mssql::suspect_pages::SOURCE.into(),
                title: culprit_model::LocalizedText::engine(""),
                provenance: culprit_model::SectionProvenance {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    scan_id: Some(report.snapshot.id.clone()),
                    database: None,
                    taken_at: culprit_model::UtcInstant::parse(&report.snapshot.taken_at).unwrap(),
                },
                status: culprit_model::SectionStatus::Unavailable,
                sources: Vec::new(),
                observed_rows: None,
                unavailable_reasons: Vec::new(),
                limitations: Vec::new(),
            },
            body: Default::default(),
        })
        .unwrap();
    assert_eq!(roster.admit_value(&report), Err(ValueAdmissionError::InvalidValue));
    assert_eq!(ResolvedReport::resolve(&report, &roster).err(), Some(EngineRefusal::InvalidSource));

    let foreign_identity = mysql().database_identity();
    let mut prepared = report.clone();
    prepared.snapshot.identity = Some(foreign_identity.clone());
    let mut retained = report.clone();
    retained.evidence.as_mut().unwrap().input.identity = Some(foreign_identity.clone());
    report.evidence.as_mut().unwrap().collected.as_mut().unwrap().identity = Some(foreign_identity);
    for candidate in [report, prepared, retained] {
        for roster in [&roster, &culprit_portable_roster::builtin_roster()] {
            assert_eq!(observe(|| roster.admit_value(&candidate)), (Err(ValueAdmissionError::InvalidValue), 0, 0));
            assert_eq!(
                observe(|| ResolvedReport::resolve(&candidate, roster).err()),
                (Some(EngineRefusal::InvalidSource), 0, 0)
            );
        }
    }
}

#[test]
fn a_mixed_owner_plan_retains_its_independent_identity() {
    let roster = culprit_portable_roster::builtin_subset(&[
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ])
    .unwrap();
    let mut snapshot = sqlite();
    snapshot.identity = Some(snapshot.database_identity());
    let plan = mysql().workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap();
    assert_eq!(plan.engine, culprit_portable_roster::engine_ids::MYSQL);
    snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
    assert!(ResolvedSnapshot::resolve(&snapshot, &roster).is_ok());
}

#[test]
fn the_first_of_two_excluded_typed_plan_owners_wins() {
    fn plan(snapshot: Snapshot) -> culprit_portable_roster::BuiltinPlan {
        snapshot.workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap()
    }

    let sql_server: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut snapshot = sqlite();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries[0].plan = Some(plan(mysql()));
    queries[1].plan = Some(plan(sql_server));
    assert_eq!(
        ResolvedSnapshot::resolve(&snapshot, &roster).err(),
        roster.resolve(&culprit_portable_roster::engine_ids::MYSQL).err()
    );
    snapshot.workload.as_mut().unwrap().queries.swap(0, 1);
    assert_eq!(
        ResolvedSnapshot::resolve(&snapshot, &roster).err(),
        roster.resolve(&culprit_portable_roster::engine_ids::MSSQL).err()
    );
    assert!(ResolvedSnapshot::resolve(&snapshot, &culprit_portable_roster::builtin_roster()).is_ok());
}
