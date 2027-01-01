use super::*;
use crate::capture_fixtures::mssql_test_ext::{MssqlAnswer, MssqlDiagnosticSignal, MssqlPrerequisite};
use culprit_core::telemetry::{
    EngineSignal,
    publication::{self, PublishedQuestion},
};
use culprit_evidence::delivery::evidence::RowReceipt;
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest, valid_digest};
use culprit_mssql::diagnostic_signal::LogWriteLimit;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{
    ActivityWaitClass, DiagnosticEvidenceRef, TelemetryStream, collector_fleet::DiagnosticAnalysisIssue,
};
use serde_json::{Map, Value, json};

#[tokio::test]
async fn diagnostic_warehouse_details_restore_only_authenticated_scopes_and_match_exact_native_receipts() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    let mut seen = Vec::new();
    for (source, records) in crate::capture_fixtures::diagnostics::diagnostic_evidence_cases() {
        let recovery = crate::capture_fixtures::Recovery::capture(
            "fixture:test",
            catalog.digest(),
            source.clone(),
            records.clone(),
            230_000,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let batch =
            range.manifest().batches.iter().find(|batch| batch.stream == TelemetryStream::OperationalSamples).unwrap();
        let original = ExportedRecord::new_in(
            &source,
            &range.manifest().capture,
            records[0].clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(1, &original).unwrap();
        let schema = catalog.get(batch.stream).unwrap();
        let values: Map<String, Value> = schema
            .fields()
            .iter()
            .zip(schema.project(&input).unwrap())
            .map(|(field, value)| (field.name.into(), value))
            .collect();
        let mut scope = values["Details"]["episode"]["scope"].as_object().unwrap().clone();
        assert!(scope.remove("key").is_some());
        seen.extend(scope.remove("seen"));
        assert!(scope.is_empty(), "nothing else of the scope is in the row: {scope:?}");
        assert!(!serde_json::to_string(&input).unwrap().contains("private-diagnostic"));
        let decode::Decoded::Record(decoded) = decode::record(&range, batch.stream, &values, &batch.rows[0]).unwrap()
        else {
            panic!("the exact target is reconstructed from authenticated private recovery authority")
        };
        assert_eq!(*decoded, original);
        assert_eq!(RowReceipt::from_export(&decoded, 1).unwrap(), batch.rows[0]);
        for target in [serde_json::to_value(&source.target).unwrap(), json!({"kind":"database","database":"forged"})] {
            let mut injected = values.clone();
            injected.get_mut("Details").unwrap()["episode"]["scope"]["target"] = target;
            assert!(
                decode::record(&range, batch.stream, &injected, &batch.rows[0]).is_err(),
                "warehouse target injection is never trusted or silently overridden"
            );
        }
    }
    assert_eq!(seen, [json!({"only_writer": true})], "what one poll found out is in the row of its own incident");
}

#[test]
fn missing_unrelated_or_wrong_private_scope_bindings_reject_revisions_and_checkpoint_admission() {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = crate::capture_fixtures::fixture().0.capture;
    for (source, records) in crate::capture_fixtures::diagnostics::diagnostic_evidence_cases() {
        for shape in ["missing", "unrelated", "wrong-value"] {
            let mut broken = source.clone();
            let SourceObservation::Diagnostics(description) = &mut broken.observation else { panic!() };
            let (key, scope) = description.scope_bindings.first_key_value().unwrap();
            let key = key.clone();
            let mut scope = scope.clone();
            scope.source = "unrelated-native-source".into();
            description.scope_bindings = match shape {
                "missing" => Default::default(),
                "unrelated" => [(scope.binding_key().unwrap(), scope)].into(),
                "wrong-value" => [(key, scope)].into(),
                _ => unreachable!(),
            };
            for record in &records {
                assert!(
                    ExportedRecord::new_in(
                        &broken,
                        &capture,
                        record.clone(),
                        roster.require(&broken.target.engine()).unwrap()
                    )
                    .is_err(),
                    "{shape}/{:?}",
                    record.stream()
                );
            }
        }
    }
}

#[tokio::test]
async fn source_read_answers_publish_only_closed_consistency_metadata_and_require_the_original_payload() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    for case in [
        crate::capture_fixtures::incident_history::IncidentHistoryCase::TemporaryResources,
        crate::capture_fixtures::incident_history::IncidentHistoryCase::TemporaryResourcesPartial,
    ] {
        let (source, records) = crate::capture_fixtures::incident_history::incident_history_evidence(case);
        let recovery = crate::capture_fixtures::Recovery::capture(
            "fixture:test",
            catalog.digest(),
            source.clone(),
            records.clone(),
            230_001,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let batch =
            range.manifest().batches.iter().find(|batch| batch.stream == TelemetryStream::OperationalSamples).unwrap();
        let original = ExportedRecord::new_in(
            &source,
            &range.manifest().capture,
            records[0].clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
        let original_bytes = serde_json::to_vec(&original).unwrap();
        let input = Envelope::committed(&range, &batch.batch_id).unwrap().input(1, &original).unwrap();
        let stages = input.get("Details").unwrap()["episode"]["source_reads"].as_array().unwrap();
        let [public] = stages.as_slice() else { panic!("one enrolled temporary-space question") };
        let keys = public.as_object().unwrap().keys().map(String::as_str).collect::<std::collections::BTreeSet<_>>();
        let shown =
            ["question", "focus_key", "state", "result", "asked_from", "answered_from", "content_sha256", "withheld"];
        assert_eq!(keys, shown.into_iter().collect());
        assert_eq!(public["withheld"], json!(["target", "proof", "answer"]));
        assert_eq!(public["state"], "answered");
        assert_eq!(public["question"], serde_json::json!({"mssql": "temporary-space-contributors"}));
        assert!(valid_digest(public["content_sha256"].as_str().unwrap()));
        let schema = catalog.get(batch.stream).unwrap();
        let values: Map<String, Value> = schema
            .fields()
            .iter()
            .zip(schema.project(&input).unwrap())
            .map(|(field, value)| (field.name.into(), value))
            .collect();
        assert!(matches!(
            decode::record(&range, batch.stream, &values, &batch.rows[0]).unwrap(),
            decode::Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
        ));
        let copy = |values: &Map<String, Value>| publication::archived_revision(&source, batch.stream, values);
        assert_eq!(serde_json::to_vec(&original).unwrap(), original_bytes);
        let restored: ExportedRecord = serde_json::from_slice(&original_bytes).unwrap();
        assert_eq!(restored, original);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::DiagnosticRevision(revision),
            ..
        }) = &restored.record
        else {
            panic!()
        };
        assert_eq!(copy(&values).unwrap(), ArchivedCopy::Whole(publication::published(revision).unwrap()));
        let SourceReadStageState::Answered { answer } = &revision
            .episode
            .source_reads
            .get(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors))
            .unwrap()
            .state
        else {
            panic!()
        };
        let SourceReadAnswer::Mssql(MssqlAnswer::TemporaryResources(answer)) = answer.as_ref() else {
            panic!("expected temporary-resource answer")
        };
        assert!(answer.basis_context.has_qualified_local_owner());
        assert!(answer.result_context.has_qualified_local_owner());
        assert_ne!(answer.basis_context.observed_until, answer.result_context.observed_from);
        // Both destination conformance readers separately exercise the real authenticated payload fallback.
        for key in ["focus_key", "content_sha256"] {
            let mut changed = values.clone();
            changed.get_mut("Details").unwrap()["episode"]["source_reads"][0][key] =
                json!(digest(b"forged public key"));
            assert!(matches!(
                decode::record(&range, batch.stream, &changed, &batch.rows[0]).unwrap(),
                decode::Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired)
            ));
        }
        let unknown = json!("something that this release doesn't know");
        type Change<'c> = &'c dyn Fn(&mut Value);
        let changes: [(&str, Change<'_>); 4] = [
            ("an answer without its capture", &|details| details["episode"]["source_reads"][0]["result"] = Value::Null),
            ("a row that isn't there", &|details| {
                details["episode"]["source_reads"][0]["asked_from"] = json!([u32::MAX]);
            }),
            ("a part that nobody named", &|details| {
                details["episode"]["source_reads"][0]["answer"] = unknown.clone();
            }),
            ("another revision", &|details| details["id"] = json!(digest(b"another revision"))),
        ];
        for (what, change) in changes {
            let mut changed = values.clone();
            change(changed.get_mut("Details").unwrap());
            assert!(copy(&changed).is_err(), "{what}");
        }
    }
}

#[test]
fn every_existing_pointer_stage_is_curated_without_publishing_its_original_target_or_scope() {
    let roster = culprit_portable_roster::builtin_roster();
    let fixture =
        crate::capture_fixtures::investigations::compiler_admission::compiler_admission_investigation_fixture();
    let source = fixture.baseline_source;
    let mut record = fixture.baseline_record.record;
    let TelemetryRecord::Activity(actor) = &mut record else { panic!() };
    let wait = actor.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::LogRateGovernance);
    wait.native_type = Some("LOG_RATE_GOVERNOR".into());
    let capture = CaptureIdentity {
        observation_id: "original-log-wait".into(),
        revision: Some(CaptureRevision {
            outbox_id: "public-stage-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let original =
        ExportedRecord::new_in(&source, &capture, record, roster.require(&source.target.engine()).unwrap()).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &digest(b"log-wait-manifest"), &original, 0).unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(reference),
        target: source.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedLogRateWait),
    };
    for state in [
        SourceReadStageState::Pending,
        SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
        SourceReadStageState::Collecting,
        SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::Interrupted },
    ] {
        let stage = SourceReadStage::new(focus.clone(), state);
        let raw = serde_json::to_vec(&stage).unwrap();
        let TelemetryRecord::Activity(actor) = &original.record else { panic!() };
        let mut episode = DiagnosticEpisode::start(
            source.diagnostic_scope().unwrap(),
            DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance {
                key: actor.key.clone(),
                statement_identity: actor.statement_identity.clone(),
                code: None,
                limit: LogWriteLimit::Database,
            })),
            culprit_model::UtcInstant::parse(&source.observation.activity().unwrap().at).unwrap(),
            focus.basis.as_ref().clone(),
        )
        .unwrap();
        episode.source_reads = SourceReadStages::from_stages(vec![stage.clone()]).unwrap();
        let inputs = std::slice::from_ref(focus.basis.as_ref());
        let public = publication::question(&episode, &stage, inputs).unwrap();
        assert!(publication::question(&episode, &stage, &[]).is_err(), "it starts from a row that nobody named");
        assert_eq!((&public.focus_key, public.question), (&focus.key().unwrap(), focus.question));
        assert_eq!(public.content_sha256, digest(&raw));
        let row = serde_json::to_value(&public).unwrap();
        assert_eq!(serde_json::from_value::<PublishedQuestion>(row.clone()).unwrap(), public);
        assert!(serde_json::from_value::<SourceReadStage>(row).is_err(), "a public copy is not source authority");
        assert_eq!(serde_json::to_vec(&stage).unwrap(), raw);
    }
}
