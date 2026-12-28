use super::*;
use culprit_core::telemetry::*;
use culprit_mssql::catalog::{
    interpretation::scan::{CatalogScan, Table},
    projection::MssqlTableExt,
};
use culprit_workspace::fixture_admission::cases::TableTemporalCase;
use culprit_workspace::fixture_admission::recorded::table_temporal_evidence;
type MssqlFact = culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, culprit_core::Observation>;
fn scan(case: TableTemporalCase) -> Report {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let (_, records) = table_temporal_evidence(case);
    let TelemetryRecord::Operational(row) = &records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(MssqlFact::MssqlTable(native))) =
        &row.body
    else {
        panic!()
    };
    report.snapshot.tables[0].native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
    report.snapshot.tables[0].own_mut::<MssqlTableExt>().unwrap().temporal_configuration =
        Some(native.temporal_configuration.clone());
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
        let first_table = &report.snapshot.tables[0];
        let expected = CatalogScan { engine: &report.snapshot.server.engine, sources: &report.snapshot.sources }
            .temporal(
                first_table.own::<MssqlTableExt>().into_iter().map(|native| Table::from((&first_table.base, native))),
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
    report.snapshot.tables[0]
        .own_mut::<MssqlTableExt>()
        .unwrap()
        .temporal_configuration
        .as_mut()
        .unwrap()
        .history_retention_period_unit = Some(7);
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
    other.native = None;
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
    source.reason = Some(culprit_model::LocalizedText::engine(CANARY));

    let granted = super::table_for(&report, &name, AgentAccess::Query).unwrap();
    assert_eq!(granted["temporal_configuration"]["source_reason"], CANARY);

    let stats = super::table_for(&report, &name, AgentAccess::Stats).unwrap();
    assert!(stats["temporal_configuration"]["source_reason"].is_null(), "Stats leaked source_reason: {stats}");
    assert!(!stats.to_string().contains(CANARY), "Stats leaked temporal engine reason: {stats}");
}
