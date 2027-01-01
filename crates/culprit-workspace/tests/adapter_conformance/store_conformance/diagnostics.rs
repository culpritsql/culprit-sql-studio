use super::*;
use culprit_core::telemetry::publication as public;
use culprit_model::plan::digest;
use culprit_protocol::{CollectionSubject, DiagnosticEvidenceRef, TelemetryStream};
use std::sync::atomic::Ordering;

pub async fn diagnostic_revisions_keep_private_targets_out_of_warehouse_rows_and_restore_exact_originals<
    H: StoreEvidenceHarness,
>() {
    let mut seen = Vec::new();
    for (source, records) in crate::capture_fixtures::diagnostics::diagnostic_evidence_cases() {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let encoded = serde_json::to_string(&fixture.rows).unwrap();
        assert!(!encoded.contains("private-diagnostic") && !encoded.contains("/private/diagnostics"));
        let schema = fixture.catalog.get(TelemetryStream::OperationalSamples).unwrap();
        let details = schema.columns().iter().position(|column| column.name == "Details").unwrap();
        let native: Value = serde_json::from_str(fixture.rows[0][details].as_str().unwrap()).unwrap();
        assert!(native["episode"]["scope"].get("target").is_none());
        fixture.replies(vec![fixture.rows.clone()]);
        let captured = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
            .await
            .unwrap();
        crate::capture_fixtures::diagnostics::assert_diagnostic_capture(&captured, &source, &records);
        assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));

        let mut scope = native["episode"]["scope"].as_object().unwrap().clone();
        assert!(scope.remove("key").unwrap().is_string());
        seen.extend(scope.remove("seen"));
        assert!(scope.is_empty(), "nothing else of the scope is in the row: {scope:?}");
        let published = serde_json::to_string(&fixture.publication).unwrap();
        assert!(!published.contains("private-diagnostic"));
        for field in ["target", "partition", "key", "seen"] {
            let mut injected = fixture.rows[0].clone();
            let mut changed = native.clone();
            changed["episode"]["scope"][field] = match field {
                "target" => serde_json::to_value(&source.target).unwrap(),
                "partition" => json!({"kind":"instance-local","member":null,"epoch":null}),
                "key" => json!(digest(b"unbound native scope")),
                "seen" => json!({"only_writer": true, "target": source.target}),
                _ => unreachable!(),
            };
            injected[details] = json!(serde_json::to_string(&changed).unwrap());
            assert_changes_cost_only_themselves(&fixture, &[EvidenceFamily::OperationalSamples], &[injected]).await;
            assert!(matches!(*fixture.recovery.fault.lock().unwrap(), Fault::Stall));
        }
    }
    assert_eq!(seen, [json!({"only_writer": true})], "what one poll found out is in the row of its own incident");
}

pub async fn shared_investigation_provenance_stays_private_and_requires_explicit_native_recovery<
    H: StoreEvidenceHarness,
>() {
    let (source, records) = crate::capture_fixtures::investigations::shared::shared_investigation_evidence();
    let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
    assert!(!serde_json::to_string(&fixture.rows).unwrap().contains("private-diagnostic"));
    let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
    fixture.replies(vec![fixture.rows.clone()]);
    let preview = fixture
        .reader()
        .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
        .await
        .unwrap();
    assert!(!preview.is_read_complete());
    assert!(preview.records().is_empty());
    assert!(preview.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::NativeRepresentationRequired));
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before);
    *fixture.recovery.fault.lock().unwrap() = Fault::None;
    fixture.replies(vec![fixture.rows.clone()]);
    let restored = fixture
        .reader()
        .read_capture(
            &fixture.range,
            &[EvidenceFamily::OperationalSamples],
            EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..budget() },
            Some(fixture.recovery.as_ref()),
        )
        .await
        .unwrap();
    crate::capture_fixtures::diagnostics::assert_diagnostic_capture(&restored, &source, &records);
    assert_eq!(restored.metrics().recovery_objects, 1);
    assert_eq!(fixture.recovery.object_reads.load(Ordering::SeqCst), before + 1);
    let TelemetryRecord::Operational(row) = &restored.records()[0].row().record else { panic!() };
    let culprit_core::ObservationBody::DiagnosticRevision(revision) = &row.body else { panic!() };
    let event = revision.investigation.as_ref().unwrap();
    let Some(owner) = &event.intent.shared_owner else { panic!() };
    assert!(revision.inputs.contains(owner));
    assert!(revision.episode.scope.target.database().is_some());
    assert!(matches!(event.intent.subject(), CollectionSubject::Shared { .. }));
}

pub async fn selected_incident_revisions_survive_recovery_even_when_resolved_episodes_leave_working_set<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::incident_history::IncidentHistoryCase::ALL {
        let (source, rows) = crate::capture_fixtures::incident_history::incident_history_evidence(*case);
        let fixture = Fixture::new::<H>(source.clone(), rows.clone()).await;
        assert!(!serde_json::to_string(&fixture.rows).unwrap().contains("private-diagnostic"));
        fixture.replies(vec![fixture.rows.clone()]);
        let captured = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
            .await
            .unwrap();
        let captured = if captured.is_read_complete() {
            captured
        } else {
            assert!(captured.records().is_empty());
            assert!(captured.gaps().iter().all(|gap| gap.reason == EvidenceGapReason::NativeRepresentationRequired));
            *fixture.recovery.fault.lock().unwrap() = Fault::None;
            fixture.replies(vec![fixture.rows.clone()]);
            let restored = fixture
                .reader()
                .read_capture(
                    &fixture.range,
                    &[EvidenceFamily::OperationalSamples],
                    EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..budget() },
                    Some(fixture.recovery.as_ref()),
                )
                .await
                .unwrap();
            assert_eq!(restored.metrics().recovery_objects, 1);
            restored
        };
        crate::capture_fixtures::incident_history::assert_incident_history_capture(&captured, &source, &rows);
    }
}

/// Nobody needs the private original to know the incident. It is opened for whoever asks for its details.
pub async fn a_revision_is_read_from_its_row_alone_until_somebody_asks_for_its_original<H: StoreEvidenceHarness>() {
    let cases = crate::capture_fixtures::incident_history::IncidentHistoryCase::ALL.iter();
    let cases = cases.map(|case| crate::capture_fixtures::incident_history::incident_history_evidence(*case));
    let shared = crate::capture_fixtures::investigations::shared::shared_investigation_evidence();
    let mut private = 0;
    for (source, records) in cases.chain([shared]) {
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        let is_shown = |record: &TelemetryRecord| record.stream() == TelemetryStream::OperationalSamples;
        let records: Vec<_> = records.into_iter().filter(is_shown).collect();
        let revision = |record: &TelemetryRecord| match record {
            TelemetryRecord::Operational(row) => match &row.body {
                culprit_core::ObservationBody::DiagnosticRevision(revision) => revision.as_ref().clone(),
                _ => panic!("another observation"),
            },
            _ => panic!("another record"),
        };
        let (manifest, roster) = (fixture.range.manifest(), culprit_portable_roster::builtin_roster());
        let engine = roster.require(&source.target.engine()).unwrap();
        let references: Vec<_> = (0..)
            .zip(&records)
            .map(|(place, record)| {
                let row = ExportedRecord::new_in(&source, &manifest.capture, record.clone(), engine).unwrap();
                let captured = &manifest.capture_manifest_sha256;
                DiagnosticEvidenceRef::from_export(&source, captured, &row, place).unwrap()
            })
            .collect();
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        let budget = EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..budget() };
        for originals in [Originals::ForUnshownRows, Originals::WithinRoom, Originals::Every] {
            let before = fixture.recovery.object_reads.load(Ordering::SeqCst);
            fixture.replies(vec![fixture.rows.clone()]);
            let recovery = Some(fixture.recovery.as_ref() as _);
            let read = fixture.reader().read_records(&fixture.range, &references, originals, budget, recovery);
            let read = read.await.unwrap();
            let opened = fixture.recovery.object_reads.load(Ordering::SeqCst) - before;
            for (record, reference) in records.iter().zip(&references) {
                let expected = public::published(&revision(record)).unwrap();
                assert_eq!(read.public_copy(reference).unwrap(), Some(&expected), "{originals:?}");
                let row = read.selected(reference).unwrap().map(|row| &row.row().record);
                assert!(row.is_none_or(|row| row == record));
                assert_eq!(row.is_none(), read.gaps().iter().any(|gap| gap.reason.is_only_private()));
            }
            match originals {
                Originals::ForUnshownRows => assert_eq!(opened, 0),
                Originals::WithinRoom | Originals::Every => assert!(read.is_selection_complete()),
            }
            private += opened;
        }
    }
    assert!(private > 0, "none of the cases has an original that says more than its row");
}

pub async fn automatic_query_compilation_answers_require_original_recovery_and_preserve_context<
    H: StoreEvidenceHarness,
>() {
    for case in crate::capture_fixtures::query_compilation_followup::QueryCompilationFollowupCase::ALL {
        let (source, records) =
            crate::capture_fixtures::query_compilation_followup::query_compilation_followup_evidence(*case);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.replies(vec![fixture.rows.clone()]);
        let preview = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
            .await
            .unwrap();
        assert!(!preview.is_read_complete());
        assert!(preview.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::NativeRepresentationRequired));
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        fixture.replies(vec![fixture.rows.clone()]);
        let restored = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..budget() },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap();
        crate::capture_fixtures::query_compilation_followup::assert_query_compilation_followup_capture(
            &restored, &source, &records, *case,
        );
        assert_eq!(restored.metrics().recovery_objects, 1);
    }
}

pub async fn worker_point_requires_exact_original_recovery_and_preserves_shared_scope_native_unknowns_and_foreign_queries<
    H: StoreEvidenceHarness,
>() {
    for shared in [false, true] {
        let (source, records) = crate::capture_fixtures::worker_starvation::worker_starvation_evidence(shared);
        let fixture = Fixture::new::<H>(source.clone(), records.clone()).await;
        fixture.replies(vec![fixture.rows.clone()]);
        let preview = fixture
            .reader()
            .read_capture(&fixture.range, &[EvidenceFamily::OperationalSamples], budget(), None)
            .await
            .unwrap();
        assert!(!preview.is_read_complete());
        assert!(preview.records().is_empty());
        assert!(preview.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::NativeRepresentationRequired));
        *fixture.recovery.fault.lock().unwrap() = Fault::None;
        fixture.replies(vec![fixture.rows.clone()]);
        let restored = fixture
            .reader()
            .read_capture(
                &fixture.range,
                &[EvidenceFamily::OperationalSamples],
                EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..budget() },
                Some(fixture.recovery.as_ref()),
            )
            .await
            .unwrap();
        crate::capture_fixtures::worker_starvation::assert_worker_starvation_capture(&restored, &source, &records);
    }
}
