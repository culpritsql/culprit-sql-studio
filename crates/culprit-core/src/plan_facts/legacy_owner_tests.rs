use crate::{Report, ResolvedReport, engines::ValueAdmissionError};

fn sqlite_report() -> Report {
    serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.report.json")).unwrap()
}

#[test]
fn a_showplan_cache_verdict_keeps_its_owner_without_parameter_rows() {
    let sqlite = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    let mut plan = sqlite_report().snapshot.workload.unwrap().queries.into_iter().find_map(|q| q.plan).unwrap();
    let sql_server = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    let native: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let native_plan = native.queries().iter().find_map(|q| q.plan.as_ref()).unwrap();
    assert_eq!(sql_server.admit_value(native_plan), Ok(()));
    assert_eq!(sqlite.admit_value(&plan), Ok(()));

    let parameters = super::PlanParameterContext {
        retrieved_from_cache: Some(false),
        parameters: vec![],
        uses: vec![],
        issues: vec![],
    };
    assert!(parameters.is_valid());
    plan.facts_mut().parameter_context = Some(parameters);
    assert_eq!(
        sqlite.admit_value(&plan),
        Err(ValueAdmissionError::Refused(sqlite.resolve(&crate::engine_ids::MSSQL).unwrap_err()))
    );
    assert_eq!(culprit_portable_roster::builtin_roster().admit_value(&plan), Ok(()));
}

#[test]
fn postgres_plan_metadata_uses_the_yugabyte_producer_when_shared() {
    let owned: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/yugabyte-demo.json")).unwrap();
    let mut plan = owned.queries().iter().find_map(|q| q.plan.clone()).unwrap();
    let yugabyte = culprit_portable_roster::builtin_subset(&[crate::engine_ids::YUGABYTE]).unwrap();
    assert_eq!(yugabyte.admit_value(&plan), Ok(()));

    plan.edit_portable(|plan| {
        plan.root.facts_mut().estimated_rows_per_process = Some(0.0);
        Ok(())
    })
    .unwrap();
    assert_eq!(yugabyte.admit_value(&plan), Ok(()));
    plan.edit_portable(|plan| {
        plan.root.facts_mut().heap_fetches = Some(0.0);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        yugabyte.admit_value(&plan),
        Err(ValueAdmissionError::Refused(yugabyte.resolve(&crate::engine_ids::POSTGRES).unwrap_err()))
    );
}

#[test]
fn coverage_only_suspect_pages_retain_the_sql_server_owner() {
    let sqlite = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    let mut report = sqlite_report();
    assert!(ResolvedReport::resolve(&report, &sqlite).is_ok());

    report.operational.suspect_pages = Some(Box::new(
        serde_json::from_value(serde_json::json!({
            "source_state": "unavailable",
            "title": "",
            "summary": "",
            "metrics": [],
            "limitations": []
        }))
        .unwrap(),
    ));
    assert_eq!(ResolvedReport::resolve(&report, &sqlite).err(), sqlite.resolve(&crate::engine_ids::MSSQL).err());
    assert!(ResolvedReport::resolve(&report, &culprit_portable_roster::builtin_roster()).is_ok());
}

#[test]
fn explicit_false_filesort_still_claims_mysql() {
    let sqlite = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    let mut plan = sqlite_report().snapshot.workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap();
    assert_eq!(sqlite.admit_value(&plan), Ok(()));

    plan.edit_portable(|plan| {
        plan.root.facts_mut().filesort = Some(false);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        sqlite.admit_value(&plan),
        Err(ValueAdmissionError::Refused(sqlite.resolve(&crate::engine_ids::MYSQL).unwrap_err()))
    );
    assert_eq!(culprit_portable_roster::builtin_roster().admit_value(&plan), Ok(()));
}
