use super::{super::tests::NoSession, *};
use culprit_model::{CaptureIdentity, CaptureRevision, error_detail::CollectionStop, plan::digest, t};
use culprit_protocol::{
    CollectionStatus,
    read_metrics::ReadWorkSummary,
    source_overhead::{CapturedSourceAcquisition, SourceOverheadCaptureSummary},
};

type Recorded = RecordedSourceAcquisition<NoSession>;

fn original() -> Box<CapturedSourceAcquisition<NoSession>> {
    Box::new(
        CapturedSourceAcquisition::captured(
            digest(b"original"),
            SourceAcquisitionSeal::Sealed,
            SourceOverheadCaptureSummary {
                capture: CaptureIdentity {
                    observation_id: "a".repeat(32),
                    revision: Some(CaptureRevision {
                        outbox_id: "b".repeat(32),
                        owner_epoch: "1".into(),
                        sequence: "1".into(),
                    }),
                },
                engine: None,
                status: CollectionStatus::Incomplete(CollectionStop::SourceUnavailable),
                started_at: "2020-01-01T00:00:00Z".into(),
                finished_at: Some("2020-01-01T00:00:01Z".into()),
                source_queries: Some(7),
                read_metrics: Some(ReadWorkSummary {
                    connection_work: None,
                    native_session_work: None,
                    active_tasks: 0,
                    untracked_tasks: 7,
                    templates: vec![],
                }),
            },
        )
        .unwrap(),
    )
}

#[test]
fn tampered_or_provisional_saved_metadata_cannot_become_available_or_borrow_a_peer_original() {
    for cause in ["counter", "provisional", "fingerprint"] {
        let mut first = original();
        match cause {
            "counter" => first.summary.source_queries = Some(8),
            "fingerprint" => first.fingerprint = digest(b"bad"),
            _ => first.seal = SourceAcquisitionSeal::Provisional,
        }
        let reports = history(&[Recorded::Captured { read: first }]);
        assert!(
            matches!(reports.as_slice(),[HistoricalSourceOverhead::Unavailable{reason}]
            if reason==&t!("view.source_overhead.invalid_saved")),
            "{cause}"
        );
    }
}

#[test]
fn conflicts_after_a_presentation_prefix_withdraw_all_matching_copies_and_overflow_is_explicit() {
    let first = original();
    let mut changed = first.summary.clone();
    changed.source_queries = Some(9);
    let second =
        Box::new(CapturedSourceAcquisition::captured(first.manifest_sha256.clone(), first.seal, changed).unwrap());
    let mut saved = vec![Recorded::Captured { read: first }];
    saved.extend(std::iter::repeat_n(
        Recorded::Unavailable { reason: message!("view.source_overhead.initial_missing") },
        MAX_RECORDED_SOURCE_ACQUISITIONS + 1,
    ));
    saved.push(Recorded::Captured { read: second });
    let before = serde_json::to_value(&saved).unwrap();
    let reports = history(&saved);
    assert_eq!(reports.len(), MAX_RECORDED_SOURCE_ACQUISITIONS + 1);
    assert!(reports.iter().all(|report| matches!(report, HistoricalSourceOverhead::Unavailable { .. })));
    assert_eq!(serde_json::to_value(&saved).unwrap(), before);
    let HistoricalSourceOverhead::Unavailable { reason } = reports.last().unwrap() else { panic!() };
    assert_eq!(reason, &message!("view.source_overhead.history_overflow", shown = "32", recorded = "34").render());
}

#[test]
fn empty_history_is_empty_rather_than_a_claim_of_zero_current_scan_work() {
    assert!(history::<NoSession>(&[]).is_empty());
}
