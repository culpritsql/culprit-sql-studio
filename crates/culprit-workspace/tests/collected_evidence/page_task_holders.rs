use super::fixture::Fixture;
use crate::capture_fixtures::page_task_holders::PageTaskHolderCase;
use crate::capture_fixtures::page_task_holders::page_task_holder_evidence;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::plan::{DefinitionPayload, REDACTION_VERSION, digest};
use culprit_mssql::request_work::page_waits::holders::PageTaskHolderRelation;
use culprit_protocol::{DiagnosticEvidenceRef, SourcePartition, TelemetryStream};
use culprit_workspace::collected_resources;

const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];

#[tokio::test]
async fn every_holder_case_replays_the_same_point_explanation_with_exact_original_context_and_native_fields() {
    for case in PageTaskHolderCase::ALL {
        let (source, records) = page_task_holder_evidence(case);
        let (focus, point) = native(&source, &records);
        let coverage = &source.observation.snapshot().unwrap().sources[0];
        let expected = culprit_mssql::request_work::page_waits::report::holders::explain_task_holders(
            focus,
            &source.snapshot_read_context().unwrap(),
            Some(point),
            Some(&SourceOutcome {
                source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
                state: coverage.state,
                reason: None,
            }),
        )
        .unwrap();
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let capture = fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget::default()).await;
        let actual = collected_resources::page_task_holders(&capture).unwrap();
        assert!(capture.is_read_complete(), "{case:?}: {:?}", capture.gaps());
        assert_eq!(actual.context.source, source, "{case:?}");
        assert_eq!(actual.context.records.len(), 1);
        assert_eq!(
            actual.context.records[0].row,
            ExportedRecord::new(&source, capture.capture(), records[0].clone()).unwrap()
        );
        assert_eq!(serde_json::to_value(&actual.report).unwrap(), serde_json::to_value(expected).unwrap(), "{case:?}");
        assert_eq!(actual.report.original_page, focus.page);
        assert_eq!(actual.report.focus_key, focus.key().unwrap());
        assert_eq!(actual.report.target_state, Some(point.target_state));
        assert_eq!(actual.report.entries.len(), 2);
        for (entry, native) in actual.report.entries.iter().zip([&point.before, &point.after]) {
            assert_eq!(entry.observed_at, native.observed_at);
            assert_eq!(entry.relation, native.holder.relation);
            assert_eq!(entry.task, native.holder.task);
            assert_eq!(entry.request.as_ref(), native.holder.request.as_ref().map(|request| &request.key));
            assert_eq!(entry.statement.as_ref(), native.holder.request.as_ref().map(|request| &request.statement));
        }
        assert_ne!(point.before.observed_at, point.after.observed_at);
        assert_eq!(focus.task.wait_duration_ms, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
        assert_eq!(focus.participant.original.wait.as_ref().unwrap().native_type.as_deref(), Some("CXCONSUMER"));
        assert_eq!(focus.task.wait_type, "PAGELATCH_EX");
        if case == PageTaskHolderCase::DifferentHolders {
            assert_ne!(actual.report.entries[0].request, actual.report.entries[1].request);
            assert_ne!(actual.report.entries[0].statement_identity, actual.report.entries[1].statement_identity);
        }
        assert_eq!(actual.report.source_state, Some(coverage.state));
        assert!(actual.context.read_gaps.is_empty());
        assert!(actual.context.metrics.recovery_objects <= 1, "one original native batch, not per-point rereads");
    }
}

#[tokio::test]
async fn sql_preview_cannot_release_a_holder_verdict_and_exact_bounded_recovery_restores_both_native_points() {
    let (source, records) = page_task_holder_evidence(PageTaskHolderCase::LongSql);
    let focus = native(&source, &records).0.clone();
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let opens = fixture.recovery_object_reads();
    let preview = fixture.read_families(FAMILY).await;
    assert!(preview.records().is_empty());
    assert!(!preview.is_read_complete());
    assert!(matches!(
        preview.gaps()[0].reason,
        EvidenceGapReason::DetailInRecovery | EvidenceGapReason::NativeRepresentationRequired
    ));
    assert_eq!(fixture.recovery_object_reads(), opens);
    let report = collected_resources::page_task_holders(&preview).unwrap();
    assert!(report.report.entries.is_empty());
    assert_eq!(report.report.original_page, focus.page);
    assert!(report.report.target_state.is_none());
    assert_eq!(report.report.source_state, Some(SourceState::Partial));
    let bytes = fixture.range.manifest().batches[0].bytes;
    let capture =
        fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget { max_objects: 1, max_bytes: bytes }).await;
    let restored = collected_resources::page_task_holders(&capture).unwrap();
    assert_eq!(restored.context.records[0].row.record, records[0]);
    assert_eq!(restored.context.source, source);
    assert_eq!(restored.context.metrics.recovery_objects, 1);
    assert_eq!(restored.context.metrics.recovery_bytes, bytes);
    assert_eq!(fixture.recovery_object_reads() - opens, 1);
    for entry in &restored.report.entries {
        let Some(DefinitionPayload::Available { text, .. }) = &entry.statement else { panic!("exact original SQL") };
        assert!(text.len() > 1024);
        assert!(!text.contains("9264"));
    }
}

#[tokio::test]
async fn a_missing_warehouse_body_is_distinct_from_an_original_partial_or_permission_unavailable_source() {
    for case in [
        PageTaskHolderCase::QualifiedBoth,
        PageTaskHolderCase::PermissionUnavailable,
        PageTaskHolderCase::PartialWarehouseBody,
    ] {
        let (source, records) = page_task_holder_evidence(case);
        let focus = native(&source, &records).0.clone();
        let fixture = Fixture::new(source.clone(), records).await;
        let intact = fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget::default()).await;
        let report = collected_resources::page_task_holders(&intact).unwrap();
        assert_eq!(report.report.source_state, Some(SourceState::Partial));
        assert!(report.context.read_gaps.is_empty());
        assert_eq!(report.report.entries.len(), 2);
        if case == PageTaskHolderCase::PermissionUnavailable {
            assert!(report.report.entries.iter().all(|entry| entry.relation == PageTaskHolderRelation::Unavailable));
        }
        let opens = fixture.recovery_object_reads();
        fixture.remove_first_row(TelemetryStream::OperationalSamples);
        let missing = fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget::default()).await;
        let analysis = collected_resources::page_task_holders(&missing).unwrap();
        assert_eq!(analysis.context.source, source);
        assert!(analysis.context.records.is_empty());
        assert_eq!(analysis.report.original_page, focus.page);
        assert!(analysis.report.entries.is_empty() && analysis.report.target_state.is_none());
        assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
        assert_eq!(analysis.context.read_gaps[0].reason, EvidenceGapReason::MissingRows);
        assert_eq!(fixture.recovery_object_reads(), opens, "recovery cannot invent an absent row receipt");
        assert_eq!(source.observation.snapshot().unwrap().records, 1);
    }
}

#[test]
fn producer_boundary_rejects_foreign_original_receipts_native_scopes_pointers_and_invalid_payloads() {
    let (source, records) = page_task_holder_evidence(PageTaskHolderCase::QualifiedBoth);
    let capture = crate::capture_fixtures::fixture().0.capture;
    assert!(ExportedRecord::new(&source, &capture, records[0].clone()).is_ok());
    for field in ["page-receipt", "activity-receipt", "role", "member", "epoch", "database", "pointer", "payload"] {
        let mut changed_source = source.clone();
        let mut record = records[0].clone();
        let mut asked_of_another = None;
        match field {
            "role" => {
                let SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageTaskHoldersScope {
                            database_writable,
                            ..
                        })),
                    ..
                } = &mut changed_source.observation
                else {
                    panic!()
                };
                *database_writable = Some(false);
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed_source.partition else {
                    panic!()
                };
                member.native.id = "different-native-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed_source.partition else { panic!() };
                *epoch = Some("different-native-process".into());
            }
            "database" => {
                changed_source.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MSSQL,
                    "other",
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into()
            }
            "page-receipt" | "activity-receipt" => {
                let SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageTaskHoldersScope {
                            focus,
                            ..
                        })),
                    ..
                } = &mut changed_source.observation
                else {
                    panic!()
                };
                let (asked, key) = (focus.clone(), focus.key().unwrap());
                receipt(focus, field).manifest_sha256 = digest(b"another original sealed capture").into();
                assert_eq!(focus.key().unwrap(), key, "a reader sees the key, so it can't cover the digest");
                assert_ne!(*focus, asked, "the original itself still counts");
                *focus = asked;
                receipt(focus, field).row_ordinal += 1;
                asked_of_another = Some(focus.key().unwrap());
            }
            _ => {
                let TelemetryRecord::Operational(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                            culprit_core::facts::MssqlFact::PageTaskHolders(row),
                        )),
                    ..
                }) = &mut record
                else {
                    panic!()
                };
                if field == "pointer" {
                    row.after_task.as_mut().unwrap().blocking_task_address = Some("0000000000000099".into());
                } else {
                    row.before.holder.request.as_mut().unwrap().statement = DefinitionPayload::Available {
                        text: "SELECT 'private-invalid-payload'".into(),
                        sha256: culprit_model::Digest::sha256(b"different original"),
                        redaction_version: REDACTION_VERSION,
                        recompile_on_execution: None,
                        is_cut: false,
                    };
                }
            }
        }
        assert!(ExportedRecord::new(&changed_source, &capture, record.clone()).is_err(), "{field}");
        if let Some(key) = asked_of_another {
            let TelemetryRecord::Operational(culprit_core::Observation {
                key: name,
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::PageTaskHolders(row),
                    )),
                ..
            }) = &mut record
            else {
                panic!()
            };
            row.focus_key = key;
            // The question is in the row's name too.
            *name = row.key().unwrap();
            assert!(
                ExportedRecord::new(&changed_source, &capture, record).is_ok(),
                "{field}: nothing else than its question refuses the row"
            );
        }
    }
}

fn receipt<'a>(focus: &'a mut PageTaskHolderFocus, field: &str) -> &'a mut DiagnosticEvidenceRef {
    if field == "page-receipt" { &mut focus.page } else { &mut focus.participant.parent }
}

fn native<'a>(
    source: &'a CollectionDescription,
    records: &'a [TelemetryRecord],
) -> (&'a PageTaskHolderFocus, &'a PageTaskHolderObservation) {
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageTaskHoldersScope {
                focus, ..
            })),
        ..
    } = &source.observation
    else {
        panic!()
    };
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::PageTaskHolders(point),
            )),
        ..
    }) = &records[0]
    else {
        panic!()
    };
    (focus, point)
}
