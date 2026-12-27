use super::*;
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    error::ReadInterval,
    error_detail::DeliveryProblem,
    identity::{ActivityKey, NativeActivityIdentity},
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, REPRESENTATION_VERSION, batch_id};

fn reference(number: usize) -> DiagnosticCaptureRef {
    let digest = |kind: char| format!("{number:0>63}{kind}");
    let revision = CaptureRevision {
        outbox_id: format!("{number:0>32}"),
        owner_epoch: "1234".into(),
        sequence: "123456789".into(),
    };
    DiagnosticCaptureRef {
        capture: CaptureIdentity { observation_id: format!("{number:0>32}"), revision: Some(revision) },
        source_scope_id: digest('a'),
        manifest_sha256: digest('b').into(),
    }
}

/// A request that waited in this capture, with the longest name that a server gives one: its largest numbers, and times
/// with their zone. The transaction of a request that runs isn't a part of its name.
fn waiting_row(anchor: &DiagnosticCaptureRef) -> DiagnosticEvidenceRef {
    let native = || NativeActivityIdentity {
        id: u64::MAX.to_string(),
        generation: "2020-01-01T11:58:59.123456789+00:00".into(),
    };
    let key = ActivityKey { session: native(), request: Some(native()), transaction: None };
    let native_key = NativeRecordIdentity::Activity(key);
    DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: anchor.capture.clone(),
        manifest_sha256: anchor.manifest_sha256.clone(),
        source_scope_id: anchor.source_scope_id.clone(),
        stream: native_key.stream(),
        batch_id: batch_id(&anchor.capture.observation_id, native_key.stream()).unwrap(),
        native_key,
        record_id: "c".repeat(64).into(),
        payload_sha256: "d".repeat(64).into(),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 12_345,
    }
}

/// As much as an analysis can read and name. Each capture that it reads was chosen for a wait, and each one that it couldn't
/// use says when the machines were read.
fn largest() -> ContextPlan {
    let context: Vec<_> = (0..MAX_SYNTHESIS_CONTEXT_CAPTURES).map(reference).collect();
    let (from, until) = ("2020-01-01T11:59:00.123456789Z", "2020-01-01T11:59:01.123456789Z");
    let machines_at = Some(ReadInterval { from: from.into(), until: until.into() });
    let point = |anchor: &DiagnosticCaptureRef| {
        serde_json::from_value(serde_json::json!({
            "point": anchor.key().unwrap(), "anchor": anchor,
            "witness": {"purpose": "commit-wait", "row": waiting_row(anchor)},
        }))
        .unwrap()
    };
    // The name of a rule has at most 128 bytes.
    let why = locate_error!(
        DeliveryProblem::UnsupportedSchema.error(),
        "synthesis.context.a_rule_with_a_name_that_is_nearly_as_long_as_the_name_of_a_rule_may_be_and_that_no_rule_has_until_now"
    );
    let refused = |number: usize| {
        let (capture, why, machines_at) = (reference(100 + number), why.clone(), machines_at.clone());
        KeptRefusal::from(&RefusedOriginal { capture, why, is_intact: false, machines_at })
    };
    let unusable = |number: usize| SynthesisContextIssue::UnavailableOriginal { capture: reference(200 + number) };
    let issues = (1..MAX_SYNTHESIS_CONTEXT_ISSUES).map(unusable).chain([SynthesisContextIssue::ContextLimit]).collect();
    ContextPlan {
        catalogs: vec![],
        points: context.iter().map(point).collect(),
        issues,
        refused: (context.len()..MAX_NAMED_WITH_MACHINES).map(refused).collect(),
        recorded_at: canonical_time("2020-01-01T12:00:00Z").unwrap(),
        context,
    }
}

/// The queue has a fixed place for a plan. If one were too large for it, its analysis would fail each time it's tried.
#[test]
fn the_largest_plan_fits_into_the_place_that_the_queue_has_for_it() {
    let plan = largest();
    plan.validate().unwrap();
    let (bytes, place) = (capture_journal::encode(&plan).unwrap().len(), MAX_SYNTHESIS_PLAN_BYTES);
    assert!(bytes <= place, "the largest plan has {bytes} bytes, and its place {place}");
    let saved = encode_plan(&plan).unwrap();
    assert_eq!(encode_plan(&decode_plan(&saved).unwrap()).unwrap(), saved);
}

#[test]
fn a_plan_that_names_more_than_an_analysis_may_name_is_refused() {
    let mut plan = largest();
    assert!(encode_plan(&plan).is_ok());
    plan.refused.push(KeptRefusal::from(&RefusedOriginal::no_room(reference(999))));
    assert!(encode_plan(&plan).is_err());
}
