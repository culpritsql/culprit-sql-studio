use super::{
    CapturedSourceAcquisition, MAX_RECORDED_SOURCE_ACQUISITIONS, RecordedSourceAcquisition, SourceAcquisitionSeal,
};
use crate::{SourceOverheadEvidence, telemetry::ReadWorkMetrics};
use culprit_model::{CaptureIdentity, CaptureRevision, error_detail::CollectionStop, plan::digest};
use culprit_protocol::{CollectionStatus, ReadQueryMetrics};
// Preserve the exact adversarial value rather than rounding its decimal spelling.
const ROUNDTRIP_ELAPSED_MS: f64 = f64::from_bits(0x4020_3271_bcdb_be01);
fn original() -> CapturedSourceAcquisition {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let evidence = SourceOverheadEvidence {
        capture: CaptureIdentity {
            observation_id: "a".repeat(32),
            revision: Some(CaptureRevision {
                outbox_id: "b".repeat(32),
                owner_epoch: "1".into(),
                sequence: "2".into(),
            }),
        },
        engine: None,
        source: None,
        status: CollectionStatus::Incomplete(CollectionStop::SourceUnavailable),
        started_at: "2026-11-17T12:00:00Z".into(),
        finished_at: Some("2026-11-17T12:00:05Z".into()),
        source_queries: Some(1),
        read_metrics: Some(ReadWorkMetrics {
            connection_work: None,
            native_session_work: None,
            active_tasks: 0,
            untracked_tasks: 0,
            measured_loads: Default::default(),
            templates: vec![ReadQueryMetrics {
                template_id: digest(b"native template"),
                statement: culprit_model::plan::DefinitionPayload::sql_with_grammar(
                    "SELECT N'private-sql-canary'",
                    crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
                ),
                completed_tasks: 1,
                failures: 1,
                timeouts: 0,
                cancellations: 0,
                unconfirmed_cancellations: 0,
                stop_causes: vec![],
                rows_decoded: culprit_model::Counter::new(9_007_199_254_740_993),
                charged_value_bytes: culprit_model::Counter::new(18_446_744_073_709_551_615),
                client_elapsed_ms: ROUNDTRIP_ELAPSED_MS,
                slowest: None,
            }],
        }),
    };
    CapturedSourceAcquisition::captured(
        digest(b"original exact manifest"),
        SourceAcquisitionSeal::Sealed,
        evidence.summary().unwrap(),
    )
    .unwrap()
}
#[test]
fn sealed_failed_route_keeps_exact_counts_and_unknown_identity_without_private_text_or_native_authority() {
    let original = original();
    assert!(original.is_saveable());
    assert!(original.summary.engine.is_none());
    assert_eq!(original.summary.source_queries, Some(1));
    assert!(matches!(original.summary.status, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable)));
    let value = serde_json::to_value(&original).unwrap();
    assert_eq!(value["summary"]["read_metrics"]["templates"][0]["rows_decoded"], "9007199254740993");
    assert_eq!(value["summary"]["read_metrics"]["templates"][0]["charged_value_bytes"], "18446744073709551615");
    assert_eq!(value["summary"]["read_metrics"]["templates"][0]["statement"]["reason"], "restricted");
    assert!(value["summary"].get("source").is_none());
    assert!(!value.to_string().contains("private-sql-canary"));
}
#[test]
fn adversarial_floating_elapsed_values_roundtrip_with_their_consistency_fingerprint_without_rounding() {
    for elapsed in [
        51.248178375505404,
        52.314008204106244,
        97.45365320034685,
        ROUNDTRIP_ELAPSED_MS,
        0.4998322631578947,
        222.05013899999997,
        f64::from_bits(0x3ff0_0000_0000_0001),
        f64::from_bits(0x405e_dd3c_3611_3405),
    ] {
        let mut summary = original().summary;
        summary.read_metrics.as_mut().unwrap().templates[0].client_elapsed_ms = elapsed;
        let original =
            CapturedSourceAcquisition::captured(digest(b"original"), SourceAcquisitionSeal::Sealed, summary).unwrap();
        let bytes = serde_json::to_vec(&original).unwrap();
        let decoded: CapturedSourceAcquisition = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            decoded.summary.read_metrics.as_ref().unwrap().templates[0].client_elapsed_ms.to_bits(),
            elapsed.to_bits()
        );
        assert_eq!(decoded, original);
        assert!(decoded.is_valid());
    }
}
#[test]
fn a_copy_without_both_digests_can_be_opened_and_one_with_either_of_them_can_not() {
    let original = original();
    let copy = culprit_model::advice_sql::for_any_reader(|| serde_json::to_value(&original)).unwrap();
    let opened = |copy: &serde_json::Value| serde_json::from_value::<CapturedSourceAcquisition>(copy.clone()).unwrap();
    assert!(opened(&copy).is_valid());
    let whole = serde_json::to_value(&original).unwrap();
    for digest in ["manifest_sha256", "fingerprint"] {
        let mut half = copy.clone();
        assert_ne!(half[digest], whole[digest], "{digest} is withheld");
        half[digest] = whole[digest].clone();
        assert!(!opened(&half).is_valid(), "{digest}");
    }
}
#[test]
fn altered_summary_preview_native_body_and_missing_nullable_slots_cannot_restore_a_valid_saved_original() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    for mutation in ["clock", "count", "elapsed", "manifest", "sql", "native", "missing"] {
        let original = original();
        let mut value = serde_json::to_value(&original).unwrap();
        match mutation {
            "clock" => value["summary"]["finished_at"] = serde_json::json!("2026-11-17T12:00:06Z"),
            "count" => value["summary"]["source_queries"] = serde_json::json!(2),
            "elapsed" => value["summary"]["read_metrics"]["templates"][0]["client_elapsed_ms"] = serde_json::json!(8.0),
            "manifest" => value["manifest_sha256"] = serde_json::json!(digest(b"other original")),
            "sql" => {
                value["summary"]["read_metrics"]["templates"][0]["statement"] =
                    serde_json::to_value(culprit_model::plan::DefinitionPayload::sql_with_grammar(
                        "SELECT N'foreign-sql-canary'",
                        mssql_grammar,
                    ))
                    .unwrap()
            }
            "native" => {
                value["summary"]["read_metrics"]["private_native_context"] = serde_json::json!({"host":"private"})
            }
            _ => {
                value["summary"].as_object_mut().unwrap().remove("engine");
            }
        }
        assert!(
            serde_json::from_value::<CapturedSourceAcquisition>(value).map_or(true, |changed| !changed.is_valid()),
            "{mutation}"
        );
    }
    let mut changed = original();
    changed.summary.read_metrics.as_mut().unwrap().templates[0].statement =
        culprit_model::plan::DefinitionPayload::sql_with_grammar("SELECT 1", mssql_grammar);
    assert!(
        CapturedSourceAcquisition::captured(changed.manifest_sha256, changed.seal, changed.summary).is_err(),
        "a recomputed consistency hash cannot make a forbidden preview curated"
    );
}
#[test]
fn provisional_metadata_is_inspectable_but_never_replaces_a_later_sealed_original() {
    let mut summary = original().summary;
    summary.status = CollectionStatus::Incomplete(CollectionStop::Pending);
    summary.finished_at = None;
    summary.source_queries = None;
    let original = Box::new(
        CapturedSourceAcquisition::captured(digest(b"provisional"), SourceAcquisitionSeal::Provisional, summary)
            .unwrap(),
    );
    assert!(original.is_valid());
    assert!(!original.is_saveable());
    let mut recorded = vec![];
    assert!(RecordedSourceAcquisition::append(&mut recorded, original).is_err());
    assert!(recorded.is_empty());
}
#[test]
fn appending_an_acquisition_keeps_other_observations_in_place_and_refuses_a_competing_body() {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    let first = Box::new(original());
    snapshot.append_source_acquisition(first.clone()).unwrap();
    snapshot.set_posture(Some(Box::default()));
    let before = snapshot.observations.clone();
    snapshot.append_source_acquisition(first.clone()).unwrap();
    assert_eq!(snapshot.observations, before);

    let conflict =
        CapturedSourceAcquisition::captured(digest(b"another manifest"), first.seal, first.summary.clone()).unwrap();
    assert!(snapshot.append_source_acquisition(Box::new(conflict)).is_err());
    assert_eq!(snapshot.observations, before);
    let mut later = first.summary.clone();
    later.capture.observation_id = "f".repeat(32);
    let next = CapturedSourceAcquisition::captured(digest(b"next manifest"), first.seal, later).unwrap();
    snapshot.append_source_acquisition(Box::new(next)).unwrap();
    assert_eq!(&snapshot.observations[..before.len()], before);
    let records = snapshot.source_acquisitions().cloned().collect::<Vec<_>>();
    let value = serde_json::to_value(&records).unwrap();
    assert_eq!(value[0]["read"], serde_json::to_value(first).unwrap());
    assert_eq!(serde_json::from_value::<Vec<RecordedSourceAcquisition>>(value).unwrap(), records);
}

#[test]
fn exact_replays_are_idempotent_conflicting_same_revisions_refuse_and_distinct_captures_coexist() {
    let first = Box::new(original());
    let mut recorded = vec![];
    RecordedSourceAcquisition::append(&mut recorded, first.clone()).unwrap();
    RecordedSourceAcquisition::append(&mut recorded, first.clone()).unwrap();
    assert_eq!(recorded.len(), 1);
    let changed = Box::new(
        CapturedSourceAcquisition::captured(digest(b"changed body"), first.seal, first.summary.clone()).unwrap(),
    );
    assert!(RecordedSourceAcquisition::append(&mut recorded, changed.clone()).is_err());
    recorded.push(RecordedSourceAcquisition::Captured { read: changed });
    assert!(RecordedSourceAcquisition::replay(&recorded)[0].is_err());
    let mut second = first.summary.clone();
    second.capture.revision.as_mut().unwrap().sequence = "3".into();
    let second = Box::new(CapturedSourceAcquisition::captured(digest(b"other capture"), first.seal, second).unwrap());
    let mut fresh = vec![RecordedSourceAcquisition::Captured { read: first }];
    RecordedSourceAcquisition::append(&mut fresh, second).unwrap();
    assert_eq!(fresh.len(), 2);
}
#[test]
fn bounded_history_refuses_overflow_without_dropping_durable_originals_or_healing_conflicts_after_a_prefix() {
    let first = original();
    let mut recorded = vec![];
    for sequence in 1..=MAX_RECORDED_SOURCE_ACQUISITIONS {
        let mut summary = first.summary.clone();
        summary.capture.revision.as_mut().unwrap().sequence = sequence.to_string();
        RecordedSourceAcquisition::append(
            &mut recorded,
            Box::new(
                CapturedSourceAcquisition::captured(digest(sequence.to_string().as_bytes()), first.seal, summary)
                    .unwrap(),
            ),
        )
        .unwrap();
    }
    let before = recorded.clone();
    let mut summary = first.summary.clone();
    summary.capture.revision.as_mut().unwrap().sequence = "99".into();
    let overflow = CapturedSourceAcquisition::captured(digest(b"extra"), first.seal, summary).unwrap();
    assert!(RecordedSourceAcquisition::append(&mut recorded, Box::new(overflow)).is_err());
    assert_eq!(recorded, before);
    let RecordedSourceAcquisition::Captured { read: original } = &recorded[0] else { panic!() };
    recorded.push(RecordedSourceAcquisition::Captured {
        read: Box::new(
            CapturedSourceAcquisition::captured(
                digest(b"conflict beyond cap"),
                original.seal,
                original.summary.clone(),
            )
            .unwrap(),
        ),
    });
    assert!(RecordedSourceAcquisition::replay(&recorded)[0].is_err());
}
