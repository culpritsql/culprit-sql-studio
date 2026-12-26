use super::*;
use crate::capture_fixtures::own_reports;
use culprit_check_kit::own_reports::OwnReport;
use culprit_core::telemetry::*;
use culprit_model::Counter;
use culprit_model::i18n::ReportText;
use culprit_model::reports::memory_participants::MemoryParticipantExplanation;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::DeliveryProblem,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql::{
    catalog::database_properties::{DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead},
    request_work::memory::{
        ExecutionGrantQueue, ExecutionGrantResourceObservation, MssqlStoredTempdbDataLimits,
        MssqlWorkloadGroupTempdbObservation,
    },
};
use culprit_protocol::ObservationReadContext;

#[test]
fn bounded_database_property_disclosure_retains_recorded_check_metadata_without_offset_or_current_health_claims() {
    struct TestDirectory(std::path::PathBuf);
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let directory =
        TestDirectory(std::env::temp_dir().join(format!("culprit-local-checkdb-{}-{nonce}", std::process::id())));
    std::fs::create_dir(&directory.0).unwrap();
    let workspace = crate::Workspace::open_in(
        directory.0.join("workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    let path = directory.0.join("snapshot.json");
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    for (native, expected) in [
        (Some("2019-12-28T23:10:00.003"), Some("2019-12-28T23:10:00.003".to_owned())),
        (Some("1900-01-01T00:00:00.000"), Some(culprit_model::t!("view.database_properties.checkdb_not_recorded"))),
        (None, None),
    ] {
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        let mut point: DatabasePropertiesObservation = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/database-properties.native.json"
        )))
        .unwrap();
        point.last_good_checkdb_without_offset = native.map(str::to_owned);
        culprit_mssql::facts::scan::set_database_properties(
            &mut snapshot,
            Some(Box::new(DatabasePropertiesRead {
                target: culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MSSQL,
                    "sample",
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into(),
                context: ObservationReadContext::Collector {
                    observed_from: "2020-01-01T12:00:00Z".into(),
                    observed_until: "2020-01-01T12:00:01Z".into(),
                },
                source: StateSourceCoverage::collected(DATABASE_PROPERTIES_SOURCE.into(), 1),
                observation: Some(Box::new(point)),
                read_complete: true,
            })),
        )
        .unwrap();
        std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        // File reanalysis invokes the production pure interpretation without a provider or new dependency.
        let report = workspace.reports().analyze_file(&path).unwrap();
        let own = report.sections.engine_reports().find(|own| own.kind() == own_reports::database_properties::KIND);
        let policy = culprit_model::disclosure::SqlDisclosure::redacted(owner);
        let value = own.unwrap().shown(policy).only().unwrap();
        assert_eq!(value["fields_available"], 37);
        assert_eq!(value["fields_presented"], ENTRY_LIMIT);
        assert_eq!(value["fields_omitted"], 32);
        assert_eq!(value["fields"][4]["key"], "last_good_checkdb_without_offset");
        assert_eq!(value["fields"][4]["value"], json!(expected));
        assert_eq!(value["native_origin_fields"].as_array().unwrap().len(), 7);
        assert_eq!(value["native_origin_fields_available"], 7);
        assert_eq!(value["native_origin_fields_limited"], false);
        assert_eq!(value["native_origin_fields"][0]["key"], "native_database_id");
        assert_eq!(value["native_origin_fields"][0]["value"], "5");
        assert_eq!(value["native_origin_fields"][1]["key"], "catalog_database_id");
        assert_eq!(value["native_origin_fields"][1]["value"], "5");
        assert_eq!(value["native_origin_fields"][2]["value"], "2019-12-01T08:30:00.003");
        assert_eq!(value["observed_at"], "2020-01-01T12:00:00.0000001Z");
        assert!(
            value["limitations"]
                .as_array()
                .unwrap()
                .contains(&json!(culprit_model::t!("core.engines.mssql.integrity_history")))
        );
        assert!(!serde_json::to_string(&value).unwrap().contains("1900-01-01"));
        assert!(value.get("age_seconds").is_none() && value.get("fix_sql").is_none());
    }
}
