use super::fixture::Fixture;
use culprit_mssql::catalog::database_properties::DatabasePropertiesRead;
use culprit_protocol::{SourceObservation, TelemetryStream};

use crate::capture_fixtures::{database_properties::DatabasePropertiesCase, own_reports, storage::StorageCase};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::{ErrorCode, StateSourceCoverage, coverage::SourceState};

#[tokio::test]
async fn database_properties_replay_keeps_original_native_namespace_codes_unknowns_and_pure_meanings() {
    for case in DatabasePropertiesCase::ALL {
        let (source, rows) = crate::capture_fixtures::database_properties::database_properties_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        crate::capture_fixtures::assert_operational_capture(&capture, &source, &rows);
        let analysis = own_reports::database_properties::replayed(&capture);
        let report = own_reports::database_properties::only(&analysis.report);
        assert_eq!(analysis.context.source, source);
        assert_eq!(report.native_source.as_ref(), Some(&source.observation.snapshot().unwrap().sources[0]));
        assert_eq!(report.read_complete, Some(true));
        let read =
            DatabasePropertiesRead::from_rows(&source, rows.iter().map(|record| record.operational().unwrap()), true)
                .unwrap();
        // A scan makes the same report from the fact that a saved capture gives it.
        let expected = culprit_mssql::catalog::database_properties::explain(&read).unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(fixture.recovery_object_reads(), opened);
        if case == DatabasePropertiesCase::Exact {
            assert_eq!(analysis.report.fields.len(), 37);
            assert_eq!(analysis.report.native_database_id.as_deref(), Some("5"));
            assert_eq!(
                analysis
                    .report
                    .fields
                    .iter()
                    .find(|field| field.key == "target_recovery_time_seconds")
                    .unwrap()
                    .value
                    .as_deref(),
                Some("0")
            );
        }
        if let Some(point) = &read.observation {
            for (key, expected) in [
                ("native_database_id", Some(point.native_database_id.clone())),
                ("catalog_database_id", Some(point.catalog_database_id.clone())),
                ("catalog_created_without_offset", point.catalog_created_without_offset.clone()),
            ] {
                assert_eq!(
                    analysis.report.fields.iter().find(|field| field.key == key).unwrap().value,
                    expected,
                    "{case:?}/{key}"
                );
            }
            assert!(
                analysis
                    .report
                    .limitations
                    .contains(&culprit_model::t!("view.database_properties.limit.catalog_origin"))
            );
            assert!(
                analysis
                    .report
                    .limitations
                    .contains(&culprit_model::t!("view.database_properties.limit.local_replica_role"))
            );
            for (name, native, enabled_case, enabled_wording) in [
                ("encrypted", point.encrypted, DatabasePropertiesCase::Encrypted, true),
                ("ledger_enabled", point.ledger_enabled, DatabasePropertiesCase::LedgerEnabled, false),
                ("change_feed_enabled", point.change_feed_enabled, DatabasePropertiesCase::ChangeFeedEnabled, true),
                ("published", point.published, DatabasePropertiesCase::Published, false),
                ("subscribed", point.subscribed, DatabasePropertiesCase::Subscribed, false),
                ("merge_published", point.merge_published, DatabasePropertiesCase::MergePublished, false),
                ("distributor", point.distributor, DatabasePropertiesCase::Distributor, false),
                (
                    "accelerated_recovery_enabled",
                    point.accelerated_recovery_enabled,
                    DatabasePropertiesCase::AcceleratedRecoveryEnabled,
                    true,
                ),
            ] {
                let expected = (case != DatabasePropertiesCase::UnknownValues).then_some(case == enabled_case);
                assert_eq!(native, expected, "{name}");
                let property = analysis.report.fields.iter().find(|field| field.key == name).unwrap();
                let displayed = expected.map(|value| match (enabled_wording, value) {
                    (true, true) => culprit_model::t!("view.database_properties.enabled"),
                    (true, false) => culprit_model::t!("view.database_properties.disabled"),
                    (false, true) => culprit_model::t!("view.database_properties.yes"),
                    (false, false) => culprit_model::t!("view.database_properties.no"),
                });
                assert_eq!(property.value, displayed, "{name}");
            }
            let containment = analysis.report.fields.iter().find(|field| field.key == "containment").unwrap();
            assert_eq!(
                point.containment.code,
                match case {
                    DatabasePropertiesCase::PartiallyContained => Some(1),
                    DatabasePropertiesCase::UnknownValues => None,
                    DatabasePropertiesCase::UnknownCodes => Some(255),
                    _ => Some(0),
                }
            );
            assert_eq!(containment.native_description, point.containment.description);
            assert_eq!(
                containment.value,
                match case {
                    DatabasePropertiesCase::PartiallyContained =>
                        Some(culprit_model::t!("view.database_properties.state.partially_contained")),
                    DatabasePropertiesCase::UnknownValues | DatabasePropertiesCase::UnknownCodes => None,
                    _ => Some(culprit_model::t!("view.database_properties.state.not_contained")),
                }
            );
            assert!(
                analysis.report.limitations.contains(&culprit_model::t!("view.database_properties.limit.features"))
            );
            let expected_auto_shrink = match case {
                DatabasePropertiesCase::AutoShrinkEnabled => Some(true),
                DatabasePropertiesCase::UnknownValues => None,
                _ => Some(false),
            };
            assert_eq!(point.auto_shrink, expected_auto_shrink);
            let broker_enabled = match case {
                DatabasePropertiesCase::BrokerEnabled => Some(true),
                DatabasePropertiesCase::UnknownValues => None,
                _ => Some(false),
            };
            assert_eq!(point.broker_enabled, broker_enabled);
            let broker = analysis.report.fields.iter().find(|field| field.key == "broker_enabled").unwrap();
            assert_eq!(
                broker.value,
                broker_enabled.map(|value| if value {
                    culprit_model::t!("view.database_properties.enabled")
                } else {
                    culprit_model::t!("view.database_properties.disabled")
                })
            );
            assert_eq!(
                point.in_standby,
                match case {
                    DatabasePropertiesCase::Standby => Some(true),
                    DatabasePropertiesCase::UnknownValues => None,
                    _ => Some(false),
                }
            );
            assert_eq!(
                point.delayed_durability.code,
                match case {
                    DatabasePropertiesCase::DelayedDurabilityAllowed => Some(1),
                    DatabasePropertiesCase::DelayedDurabilityForced => Some(2),
                    DatabasePropertiesCase::UnknownValues => None,
                    DatabasePropertiesCase::UnknownCodes => Some(255),
                    _ => Some(0),
                }
            );
            let delayed = analysis.report.fields.iter().find(|field| field.key == "delayed_durability").unwrap();
            assert_eq!(delayed.native_description, point.delayed_durability.description);
            if matches!(case, DatabasePropertiesCase::UnknownValues | DatabasePropertiesCase::UnknownCodes) {
                assert!(delayed.value.is_none());
            }

            let auto_shrink = analysis.report.fields.iter().find(|field| field.key == "auto_shrink").unwrap();
            assert_eq!(
                auto_shrink.value,
                expected_auto_shrink.map(|enabled| if enabled {
                    culprit_model::t!("view.database_properties.enabled")
                } else {
                    culprit_model::t!("view.database_properties.disabled")
                })
            );
            let expected_native = match case {
                DatabasePropertiesCase::UnknownValues => None,
                DatabasePropertiesCase::NoRecordedCheckDb => Some("1900-01-01T00:00:00.000"),
                _ => Some("2019-12-28T23:10:00.003"),
            };
            assert_eq!(point.last_good_checkdb_without_offset.as_deref(), expected_native);
            let field =
                analysis.report.fields.iter().find(|field| field.key == "last_good_checkdb_without_offset").unwrap();
            let expected_display = match case {
                DatabasePropertiesCase::UnknownValues => None,
                DatabasePropertiesCase::NoRecordedCheckDb => {
                    Some(culprit_model::t!("view.database_properties.checkdb_not_recorded"))
                }
                _ => expected_native.map(str::to_owned),
            };
            assert_eq!(field.value, expected_display);
            assert!(analysis.report.limitations.contains(&culprit_model::t!("core.engines.mssql.integrity_history")));
            assert_eq!(analysis.report.observed_at.as_deref(), Some("2020-01-01T12:00:00.0000001Z"));
        }
        if case == DatabasePropertiesCase::UnknownCodes {
            let state = analysis.report.fields.iter().find(|field| field.key == "catalog_state").unwrap();
            assert!(state.value.is_none());
            assert_eq!(state.native_code.as_deref(), Some("255"));
            assert_eq!(state.native_description.as_deref(), Some("ONLINE"));
        }
    }
}

/// One capture answers several questions of the same poll. The host keeps the rows of its storage itself.
#[test]
fn properties_are_the_same_in_a_capture_that_also_asked_other_sources() {
    let (mut source, mut rows) =
        crate::capture_fixtures::database_properties::database_properties_evidence(DatabasePropertiesCase::Exact);
    let alone = own_reports::database_properties::explained(&source, &rows);
    let (storage, files) = crate::capture_fixtures::storage::storage_evidence(StorageCase::Exact);
    assert!(files.iter().any(|row| row.operational().unwrap().body.engine_fact().is_none()));

    let mut header = source.observation.snapshot().unwrap().clone();
    let log_rates = culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE;
    header.sources.insert(0, StateSourceCoverage::unavailable(log_rates.into(), ErrorCode::PermissionDenied, None));
    header.sources.extend(storage.observation.snapshot().unwrap().sources.iter().cloned());
    header.records += u32::try_from(files.len()).unwrap();
    assert!(header.is_valid());
    source.observation = SourceObservation::plain_snapshot(header);
    rows.extend(files);
    let beside = own_reports::database_properties::explained(&source, &rows);
    assert_eq!(serde_json::to_value(beside).unwrap(), serde_json::to_value(alone).unwrap());
}

#[tokio::test]
async fn missing_property_body_preserves_original_source_count_and_partial_read_without_hydration() {
    let (source, rows) =
        crate::capture_fixtures::database_properties::database_properties_evidence(DatabasePropertiesCase::Exact);
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let opened = fixture.recovery_object_reads();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    let analysis = own_reports::database_properties::replayed(&capture);
    let report = own_reports::database_properties::only(&analysis.report);
    assert_eq!(analysis.context.source, source);
    assert_eq!(report.native_source.as_ref().unwrap().records, 1);
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.read_complete, Some(false));
    assert!(report.fields.is_empty());
    assert!(report.observed_at.is_none());
    assert_eq!(fixture.recovery_object_reads(), opened);
}
