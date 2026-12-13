use super::*;
use culprit_core::telemetry::*;
use culprit_workspace::capture_fixtures::table_temporal::TableTemporalCase;
use culprit_workspace::capture_fixtures::table_temporal::table_temporal_evidence;
fn scan(case: TableTemporalCase) -> Report {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let (_, records) = table_temporal_evidence(case);
    let TelemetryRecord::Operational(row) = &records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlTable(native),
    )) = &row.body
    else {
        panic!()
    };
    report.snapshot.tables[0].mssql = Some(culprit_core::MssqlTableExt {
        temporal_configuration: Some(native.temporal_configuration.clone()),
        ..Default::default()
    });
    report
}
#[test]
fn selected_table_exposes_only_its_canonical_configuration_and_keeps_native_null_refusal_and_source_limits() {
    for case in [
        TableTemporalCase::SystemVersioned,
        TableTemporalCase::Infinite,
        TableTemporalCase::NativeNulls,
        TableTemporalCase::MixedAvailability,
    ] {
        let mut report = scan(case);
        let name = format!("{}.{}", report.snapshot.tables[0].schema, report.snapshot.tables[0].name);
        let expected = culprit_core::analysis::table_catalog::temporal_for_tables(
            &report.snapshot,
            std::slice::from_ref(&report.snapshot.tables[0]),
        )
        .unwrap()
        .unwrap();
        let output = super::table(&report, &name).unwrap();
        assert_eq!(output["temporal_configuration"]["fields"], json!(expected.entries[0].fields));
        assert_eq!(output["temporal_configuration"]["qualification"], expected.qualification);
        assert_eq!(output["temporal_configuration"]["limitations"], json!(expected.limitations));
        report
            .snapshot
            .sources
            .iter_mut()
            .find(|source| source.source == culprit_model::coverage::sources::TABLES)
            .unwrap()
            .state = culprit_model::coverage::SourceState::Partial;
        assert_eq!(super::table(&report, &name).unwrap()["temporal_configuration"]["source_state"], "partial");
        report.snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
        assert!(super::table(&report, &name).is_err());
    }
}
#[test]
fn unavailable_source_and_invalid_retention_cannot_become_a_healthy_or_synthetic_table_configuration() {
    let mut report = scan(TableTemporalCase::SystemVersioned);
    let name = format!("{}.{}", report.snapshot.tables[0].schema, report.snapshot.tables[0].name);
    report.snapshot.tables[0].mssql_mut().temporal_configuration.as_mut().unwrap().history_retention_period_unit =
        Some(7);
    assert!(super::table(&report, &name).is_err());
    report = scan(TableTemporalCase::SystemVersioned);
    report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap()
        .state = culprit_model::coverage::SourceState::Unavailable;
    assert!(super::table(&report, &name).is_err());
    report = scan(TableTemporalCase::SystemVersioned);
    let mut other = report.snapshot.tables[0].clone();
    other.name = "Independent".into();
    other.mssql = None;
    report.snapshot.tables.push(other);
    let other_name = format!("{}.Independent", report.snapshot.tables[0].schema);
    assert!(super::table(&report, &other_name).unwrap().get("temporal_configuration").is_none());
}

#[test]
fn table_temporal_withholds_engine_source_reason_on_stats_and_keeps_it_on_query() {
    const CANARY: &str = "CANARY_SQL_SERVER_TEMPORAL_REASON_7741";
    let mut report = scan(TableTemporalCase::SystemVersioned);
    let name = format!("{}.{}", report.snapshot.tables[0].schema, report.snapshot.tables[0].name);
    let source = report
        .snapshot
        .sources
        .iter_mut()
        .find(|source| source.source == culprit_model::coverage::sources::TABLES)
        .unwrap();
    source.state = culprit_model::coverage::SourceState::Partial;
    source.reason = Some(culprit_model::LocalizedText::raw(CANARY));

    let owner = culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let masker = IdentityMasker::unstamped();
    let granted =
        super::table_at_publication(&report, &name, owner, super::test_policy(owner, AgentAccess::Query), &masker)
            .unwrap();
    assert_eq!(granted["temporal_configuration"]["source_reason"], CANARY);

    let stats =
        super::table_at_publication(&report, &name, owner, super::test_policy(owner, AgentAccess::Stats), &masker)
            .unwrap();
    assert!(stats["temporal_configuration"]["source_reason"].is_null(), "Stats leaked source_reason: {stats}");
    assert!(!stats.to_string().contains(CANARY), "Stats leaked temporal engine reason: {stats}");
}
