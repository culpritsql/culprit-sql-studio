use crate::{
    Engine, Error, Report, ReportEvidence, ResolvedSnapshot, Snapshot,
    engines::{EngineRefusal, ResolvedReport, Roster},
};

fn sqlite() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap()
}

fn mysql() -> Snapshot {
    serde_json::from_str(include_str!("../../../../fixtures/mysql-demo.json")).unwrap()
}

#[test]
fn snapshot_admission_checks_identity_under_a_roster_with_both_owners() {
    let roster = crate::builtin_roster();
    let mut snapshot = sqlite();
    let sqlite_owner = roster.require(&Engine::Sqlite).unwrap();
    snapshot.identity = Some(snapshot.database_identity());

    assert!(ResolvedSnapshot::resolve(&snapshot, &roster).is_ok());
    assert!(ResolvedSnapshot::open(&snapshot, &roster, sqlite_owner).is_ok());

    snapshot.identity.as_mut().unwrap().engine = Engine::Mysql;
    assert_eq!(ResolvedSnapshot::resolve(&snapshot, &roster).err(), Some(EngineRefusal::InvalidSource));
    let refusal = ResolvedSnapshot::open(&snapshot, &roster, sqlite_owner).err().unwrap();
    let invalid_source: Error = EngineRefusal::InvalidSource.into();
    assert_eq!((refusal.code, refusal.message), (invalid_source.code, invalid_source.message));

    let mysql_only = Roster::new([Engine::Mysql]).unwrap();
    assert_eq!(ResolvedSnapshot::resolve(&snapshot, &mysql_only).err(), mysql_only.resolve(&Engine::Sqlite).err());
}

#[test]
fn report_admission_applies_identity_rule_to_each_snapshot_root() {
    let roster = Roster::new([Engine::Mysql, Engine::Sqlite]).unwrap();
    let mut report: Report =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap();
    let mysql = mysql();
    report.evidence = Some(ReportEvidence {
        input: Box::new(report.snapshot.clone()),
        collected: Some(Box::new(report.snapshot.clone())),
        recorded_changes: vec![],
    });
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
fn a_mixed_owner_plan_retains_its_independent_identity() {
    let roster = Roster::new([Engine::Mysql, Engine::Sqlite]).unwrap();
    let mut snapshot = sqlite();
    snapshot.identity = Some(snapshot.database_identity());
    let plan = mysql().workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap();
    assert_eq!(plan.engine, Engine::Mysql);
    snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan);
    assert!(ResolvedSnapshot::resolve(&snapshot, &roster).is_ok());
}

#[test]
fn the_first_of_two_excluded_typed_plan_owners_wins() {
    fn plan(snapshot: Snapshot) -> crate::Plan {
        snapshot.workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap()
    }

    let sql_server: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut snapshot = sqlite();
    let roster = Roster::new([Engine::Sqlite]).unwrap();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries[0].plan = Some(plan(mysql()));
    queries[1].plan = Some(plan(sql_server));
    assert_eq!(ResolvedSnapshot::resolve(&snapshot, &roster).err(), roster.resolve(&Engine::Mysql).err());
    snapshot.workload.as_mut().unwrap().queries.swap(0, 1);
    assert_eq!(ResolvedSnapshot::resolve(&snapshot, &roster).err(), roster.resolve(&Engine::Mssql).err());
    assert!(ResolvedSnapshot::resolve(&snapshot, &crate::builtin_roster()).is_ok());
}
