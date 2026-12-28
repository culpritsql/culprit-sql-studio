//! A report that only one engine has, from a saved local capture. Its engine words it and says who may read it.
use super::{
    capture_entry_reference, entry_reference, requires_query_grant, single_source_fact,
    snapshots::{SavedRead, name_of},
};
use crate::{LocalCaptureAnalysisKind, LocalOwnHistory, LocalOwnQueryHistory, LocalOwnSettings, LocalSnapshotAnalysis};
use culprit_core::{EngineReport, EngineReportKind, facts::EngineFact};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem};
use culprit_protocol::{
    CollectionTarget, SourcePartition,
    saved_report::{LocalQueryHistoryJson, SavedRows, WithoutQueryGrant},
};
use serde_json::{Value, json};

pub(super) fn allows_analysis(kind: EngineReportKind) -> bool {
    kind.without_query_grant() == Some(WithoutQueryGrant::Masked)
}

pub(super) fn snapshot_with(
    analysis: &LocalSnapshotAnalysis,
    report: &EngineReport,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    snapshot_json(analysis, report, policy).map(|(_, json)| json)
}

fn snapshot_json(
    rows: &dyn SavedRows<EngineFact>,
    report: &EngineReport,
    policy: Option<SqlDisclosure>,
) -> Result<(LocalCaptureAnalysisKind, Value)> {
    let invalid = || DeliveryProblem::InvalidContract.error();
    let declaration = report.snapshot_declaration().ok_or_else(invalid)?;
    let local = declaration.local.as_ref().ok_or_else(invalid)?;
    if local.without_query_grant == WithoutQueryGrant::Refused {
        requires_query_grant(policy)?;
    }
    Ok((LocalCaptureAnalysisKind::Engine(declaration.kind), local.json(report, rows, policy)?))
}

pub(super) fn settings_with(analysis: &LocalOwnSettings, policy: Option<SqlDisclosure>) -> Result<Value> {
    let (kind, report) = snapshot_json(analysis, analysis.report(), policy)?;
    SavedRead {
        read: analysis.read(),
        collected_from: analysis.collected_from(),
        collected_until: analysis.collected_until(),
        bytes_read: analysis.bytes_read(),
    }
    .with_report(kind, report)
}

/// A history has no header that says what one read covered. Its report says it, so only the collector's own times are
/// beside it.
pub(super) fn history_with(analysis: &LocalOwnHistory, policy: Option<SqlDisclosure>) -> Result<Value> {
    let history = analysis.report().history_declaration().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    if history.without_query_grant == WithoutQueryGrant::Refused {
        requires_query_grant(policy)?;
    }
    let name = name_of(LocalCaptureAnalysisKind::Engine(history.kind))?;
    let mut value = json!({
        "analysis": name,
        "historical_context": true,
        "collected_from": analysis.collected_from(),
        "collected_until": analysis.collected_until(),
        "local_verification_bytes": analysis.bytes_read(),
    });
    value[name] = history.json(analysis.report(), policy)?;
    Ok(value)
}

/// A query history carries either its native history window and population membership or the report's own envelope.
pub(super) fn query_history_with(analysis: &LocalOwnQueryHistory, policy: Option<SqlDisclosure>) -> Result<Value> {
    let history =
        analysis.report().query_history_declaration().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    if history.without_query_grant == WithoutQueryGrant::Refused {
        requires_query_grant(policy)?;
    }
    let name = name_of(LocalCaptureAnalysisKind::Engine(history.kind))?;
    let json =
        history.json(analysis.report(), policy).inspect_err(|_| crate::RequestOperation::presentation_failed())?;
    let mut value = match history.local_json {
        LocalQueryHistoryJson::WithPopulation => json!({
            "native_history_window": {"from": analysis.history_from(), "until": analysis.history_until()},
            "runtime_population_membership": analysis.population_membership(),
            "collected_from": analysis.collected_from(),
            "collected_until": analysis.collected_until(),
            "local_verification_bytes": analysis.bytes_read(),
        }),
        LocalQueryHistoryJson::ReportOnly => json!({
            "local_verification_bytes": analysis.bytes_read(),
        }),
    };
    value[name] = json;
    Ok(value)
}

impl SavedRows<EngineFact> for LocalSnapshotAnalysis {
    fn fact(&self, key: &str) -> Result<&EngineFact> {
        single_source_fact(self, key)?.engine_fact().ok_or_else(|| DeliveryProblem::Integrity.error())
    }

    fn reference(&self, key: &str) -> String {
        entry_reference(self, key)
    }

    fn scope(&self) -> Result<Option<&EngineFact>> {
        Ok(self.original().read().description.recorded_scope())
    }

    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        let source = &self.original().read().description;
        (&source.target, &source.partition)
    }
}

impl SavedRows<EngineFact> for LocalOwnSettings {
    fn fact(&self, _: &str) -> Result<&EngineFact> {
        Err(DeliveryProblem::Integrity.error())
    }

    fn reference(&self, key: &str) -> String {
        capture_entry_reference(&self.read().origin.capture, key)
    }

    fn scope(&self) -> Result<Option<&EngineFact>> {
        Ok(self.read().description.recorded_scope())
    }

    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        let source = &self.read().description;
        (&source.target, &source.partition)
    }
}

#[cfg(test)]
mod tests {
    use super::super::ENTRY_LIMIT;
    use crate::capture_fixtures::own_reports;
    use culprit_check_kit::own_reports::OwnReport;
    use culprit_model::coverage::StateSourceCoverage;
    use culprit_mssql::catalog::database_properties::{
        DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead,
    };
    use culprit_protocol::ObservationReadContext;
    use serde_json::json;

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
            let mut snapshot: culprit_core::SnapshotDraft = serde_json::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/mssql-demo.json"
            )))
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
}
