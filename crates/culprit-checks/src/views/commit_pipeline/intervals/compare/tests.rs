use culprit_check_kit::test_support::profile;
use culprit_model::{
    ActivityKey, CaptureIdentity, CaptureRevision, DatabaseIdentity, NativeActivityIdentity,
    coverage::StateSourceCoverage, i18n::ReportText,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, TelemetryStream,
};

use super::*;

const AT: &str = "2026-10-11T12:00:00Z";

fn capture(id: &str) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: "0".repeat(64),
        source_scope_id: "1".repeat(64),
    }
}

fn report() -> CommitPipelineReport<()> {
    let DiagnosticCaptureRef { capture, manifest_sha256, source_scope_id } = capture("primary");
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "7".into(), generation: "1".into() },
        request: None,
        transaction: None,
    };
    let words: ReportText = culprit_model::message!("view.commit_pipeline.verify").into();
    CommitPipelineReport {
        original: DiagnosticEvidenceRef {
            capture,
            manifest_sha256,
            source_scope_id,
            stream: TelemetryStream::ActivityObservations,
            native_key: NativeRecordIdentity::Activity(actor.clone()),
            batch_id: "batch".into(),
            record_id: "record".into(),
            payload_sha256: "2".repeat(64),
            representation_version: 1,
            row_ordinal: 0,
        },
        context: NativeReadContext {
            target: DatabaseIdentity::server(profile::ID, "orders", "db.invalid", 1000, None).into(),
            partition: SourcePartition::Target,
            observed_from: AT.into(),
            observed_until: AT.into(),
            database_writable: None,
        },
        observed_at: AT.into(),
        source_state: SourceState::Collected,
        read_complete: true,
        native_rows: 1,
        observed_rows: 1,
        actor,
        statement: None,
        native_wait: None,
        wait_ms: None,
        stage: None,
        inputs: Vec::new(),
        facts: Vec::new(),
        increases: Vec::new(),
        intervals: Vec::new(),
        interval_gaps: Vec::new(),
        context_summaries: Vec::new(),
        examined_rows: 0,
        facts_limited: false,
        title: String::new(),
        summary: words.clone(),
        mechanism: None,
        investigation: words.clone(),
        verify: words,
        limitations: Vec::new(),
    }
}

/// Why two reads around the commit gave no interval. The first read is incomplete, so a pair that may be compared
/// stops at the next rule instead.
fn refusal(captures: [&str; 2], [before, after]: [[&'static str; 2]; 2]) -> Issue {
    let captures = captures.map(capture);
    let coverage = StateSourceCoverage::collected("fixture-counters".into(), 1);
    let frame = |at: usize, [observed_from, observed_until]: [&'static str; 2]| Frame {
        capture: &captures[at],
        read_complete: at == 1,
        context: None,
        observed_from,
        observed_until,
        coverage: &coverage,
        points: Vec::new(),
        key: String::new(),
    };
    let mut report = report();
    append(&[frame(0, before), frame(1, after)], &mut report).unwrap();
    let [gap] = report.interval_gaps.as_slice() else { panic!("one gap, not {:?}", report.interval_gaps) };
    gap.reason
}

#[test]
fn only_two_captures_with_time_between_them_are_compared() {
    let before = ["2026-10-11T11:59:00Z", "2026-10-11T11:59:01Z"];
    let after = ["2026-10-11T12:01:00Z", "2026-10-11T12:01:01Z"];
    assert_eq!(refusal(["a", "b"], [before, after]), Issue::IncompleteRead);
    assert_eq!(refusal(["a", "b"], [[before[0], AT], after]), Issue::IncompleteRead);
    assert_eq!(refusal(["a", "a"], [before, after]), Issue::ObservationOrder);
    let ends_before_it_began = [after[0], "2026-10-11T11:00:00Z"];
    assert_eq!(refusal(["a", "b"], [before, ends_before_it_began]), Issue::ObservationOrder);
}
