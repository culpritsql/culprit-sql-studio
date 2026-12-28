use super::*;
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_mssql::catalog::{
    interpretation::scan::{CatalogScan, Index, Table},
    projection::{MssqlIndexExt, MssqlTableExt},
};
use culprit_workspace::fixture_admission::cases::IndexConfigurationCase;
use culprit_workspace::fixture_admission::recorded::index_configuration_evidence;
use culprit_workspace::reports::fixtures::ReportFixture;
type MssqlFact = culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, culprit_core::Observation>;
fn scan(case: IndexConfigurationCase) -> Report {
    let mut report: Report = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    let (_, records) = index_configuration_evidence(case);
    let TelemetryRecord::Operational(row) = &records[0] else { panic!() };
    match &row.body {
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(MssqlFact::MssqlIndex(
            native,
        ))) => {
            let mut index = report.snapshot.indexes[0].clone();
            index.schema = native.parent_schema.clone();
            index.table = native.parent_name.clone();
            index.name = native.name.clone();
            index.native = Some(culprit_core::NativeIndexFacts::Mssql(Default::default()));
            index.own_mut::<MssqlIndexExt>().unwrap().configuration = native.configuration.clone();
            report.snapshot.tables[0].schema = native.parent_schema.clone();
            report.snapshot.tables[0].name = native.parent_name.clone();
            report.snapshot.tables[0].native = None;
            report.snapshot.indexes = vec![index];
        }
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(MssqlFact::MssqlTable(
            native,
        ))) => {
            report.snapshot.tables[0].schema = native.schema.clone();
            report.snapshot.tables[0].name = native.name.clone();
            report.snapshot.tables[0].is_heap = Some(true);
            report.snapshot.tables[0].native = Some(culprit_core::NativeTableFacts::Mssql(Default::default()));
            report.snapshot.tables[0].own_mut::<MssqlTableExt>().unwrap().heap_configuration =
                native.heap_configuration.clone();
            report.snapshot.indexes.clear();
        }
        _ => panic!(),
    }
    report.snapshot.tables.truncate(1);
    report
}
#[test]
fn selected_index_and_heap_share_canonical_values_without_borrowing_saved_prose() {
    for case in [
        IndexConfigurationCase::Mixed,
        IndexConfigurationCase::NativeNulls,
        IndexConfigurationCase::UnavailableColumn,
        IndexConfigurationCase::Heap,
    ] {
        let mut report = scan(case);
        let stale = json!({"engine": "mssql", "report": {"kind": "index_configuration", "body": []}});
        report.put_engine_fixture(serde_json::from_value::<culprit_core::EngineReport>(stale).unwrap());
        let selected = &report.snapshot.tables[0];
        let name = format!("{}.{}", selected.schema, selected.name);
        let output = super::table(&report, &name).unwrap();
        let catalog = CatalogScan { engine: &report.snapshot.server.engine, sources: &report.snapshot.sources };
        let (actual, expected) = if case == IndexConfigurationCase::Heap {
            (
                &output["heap_configuration"],
                catalog
                    .heaps(
                        selected.own::<MssqlTableExt>().into_iter().map(|native| Table::from((&selected.base, native))),
                    )
                    .unwrap()
                    .unwrap(),
            )
        } else {
            let index = &report.snapshot.indexes[0];
            (
                &output["indexes"][0]["persisted_configuration"],
                catalog
                    .indexes(index.own::<MssqlIndexExt>().into_iter().map(|native| Index::from((&index.base, native))))
                    .unwrap()
                    .unwrap(),
            )
        };
        assert_eq!(actual["entries"][0]["partitions"], json!(expected.entries[0].partitions));
        assert_eq!(actual["qualification"], expected.qualification);
        assert_eq!(actual["limitations"], json!(expected.limitations));
    }
}
#[test]
fn selected_configuration_cannot_promote_unavailable_foreign_or_changed_native_parent() {
    for cause in ["unavailable", "engine", "parent"] {
        let mut report = scan(IndexConfigurationCase::Mixed);
        let selected = &report.snapshot.tables[0];
        let name = format!("{}.{}", selected.schema, selected.name);
        match cause {
            "unavailable" => {
                report
                    .snapshot
                    .sources
                    .iter_mut()
                    .find(|source| source.source == culprit_model::coverage::sources::INDEXES)
                    .unwrap()
                    .state = SourceState::Unavailable
            }
            "engine" => report.snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES,
            _ => {
                report.snapshot.indexes[0]
                    .own_mut::<MssqlIndexExt>()
                    .unwrap()
                    .configuration
                    .as_mut()
                    .unwrap()
                    .parent_name = "Different".into()
            }
        }
        assert!(super::table(&report, &name).is_err(), "{cause}");
    }
}
