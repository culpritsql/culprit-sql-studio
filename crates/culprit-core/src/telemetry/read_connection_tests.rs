use crate::telemetry::ReadWorkMetrics;
use culprit_model::plan::digest;
use culprit_protocol::{
    ReadConnectionAttempt, ReadConnectionOutcome, ReadConnectionPhase, ReadConnectionStage, ReadConnectionUse,
    ReadConnectionWork,
};

fn completed() -> ReadConnectionWork {
    let work = ReadConnectionWork {
        attempted: 1,
        omitted_attempts: 0,
        omitted_phases: 0,
        active_phases: 0,
        unconfirmed_phases: 0,
        attempts: vec![ReadConnectionAttempt {
            ordinal: 1,
            connection_use: ReadConnectionUse::AuthenticatedReuse,
            reader_generation: Some("1".into()),
            phases: vec![
                ReadConnectionPhase {
                    stage: ReadConnectionStage::Acquire,
                    template_id: None,
                    outcome: ReadConnectionOutcome::Completed,
                    client_started_at: "2026-11-23T01:00:00Z".into(),
                    client_finished_at: Some("2026-11-23T01:00:01Z".into()),
                    client_elapsed_ms: Some(1.0),
                },
                ReadConnectionPhase {
                    stage: ReadConnectionStage::FirstQuery,
                    template_id: Some(digest(b"private original SQL")),
                    outcome: ReadConnectionOutcome::Failed {
                        code: culprit_model::error::ErrorCode::PermissionDenied,
                        native_code: None,
                    },
                    client_started_at: "2026-11-23T01:00:01Z".into(),
                    client_finished_at: Some("2026-11-23T01:00:02Z".into()),
                    client_elapsed_ms: Some(1.0),
                },
            ],
            omitted_phases: 0,
        }],
    };
    assert!(work.is_valid());
    work
}

#[test]
fn reused_session_and_failed_first_query_remain_separate_from_a_fresh_login_or_database_identity() {
    let work = completed();
    assert_eq!(work.attempted, 1);
    assert_eq!(work.attempts[0].connection_use, ReadConnectionUse::AuthenticatedReuse);
    assert_eq!(work.attempts[0].phases[0].outcome, ReadConnectionOutcome::Completed);
    assert!(matches!(
        work.attempts[0].phases[1].outcome,
        ReadConnectionOutcome::Failed { code: culprit_model::error::ErrorCode::PermissionDenied, .. }
    ));
    let mut missing = serde_json::to_value(&work).unwrap();
    missing["attempts"][0].as_object_mut().unwrap().remove("reader_generation");
    assert!(serde_json::from_value::<ReadConnectionWork>(missing).is_err());
    let text = serde_json::to_string(&work).unwrap();
    assert!(!text.contains("private original SQL"));
    let replay = serde_json::from_str::<ReadConnectionWork>(&text).unwrap();
    assert!(replay.is_valid());
    assert_eq!(replay.attempted, work.attempted);
    assert_eq!(replay.attempts[0].connection_use, work.attempts[0].connection_use);
    assert_eq!(replay.attempts[0].phases[1].outcome, work.attempts[0].phases[1].outcome);
    assert_eq!(replay.attempts[0].phases[0].client_started_at, work.attempts[0].phases[0].client_started_at);
    assert_eq!(replay.attempts[0].phases[0].client_finished_at, work.attempts[0].phases[0].client_finished_at);
}

#[test]
fn malformed_counts_clocks_generation_and_reuse_cannot_claim_a_valid_original() {
    type Alter = fn(&mut ReadConnectionWork);
    for (name, alter) in [
        ("count", (|work: &mut ReadConnectionWork| work.attempted += 1) as Alter),
        ("ordinal", |work| work.attempts[0].ordinal = 2),
        ("generation", |work| work.attempts[0].reader_generation = None),
        ("clock", |work| work.attempts[0].phases[0].client_started_at = "native unknown".into()),
        ("nonfinite", |work| work.attempts[0].phases[0].client_elapsed_ms = Some(f64::INFINITY)),
        ("reuse-login", |work| work.attempts[0].phases[1].stage = ReadConnectionStage::HandshakeAndLogin),
        ("query-template", |work| work.attempts[0].phases[1].template_id = None),
    ] {
        let mut work = completed();
        alter(&mut work);
        assert!(!work.is_valid(), "{name}");
    }
}

#[test]
fn explicit_nullable_acquisition_field_and_curated_summary_preserve_codes_without_native_authority() {
    let empty = ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        templates: vec![],
        native_session_work: None,
    };
    let mut metrics = empty.clone();
    metrics.connection_work = Some(Box::new(completed()));
    assert!(metrics.is_valid());
    let public = serde_json::to_value(metrics.summary(None).unwrap()).unwrap();
    assert_eq!(public["connection_work"], serde_json::to_value(metrics.connection_work).unwrap());
    let mut raw = serde_json::to_value(empty).unwrap();
    raw.as_object_mut().unwrap().remove("connection_work");
    assert!(serde_json::from_value::<ReadWorkMetrics>(raw).is_err());
}

#[test]
fn valid_but_changed_or_disappeared_completed_entries_are_not_recorder_progress() {
    type Alter = fn(&mut ReadConnectionWork);
    let original = completed();
    for (name, alter) in [
        (
            "empty",
            (|work: &mut ReadConnectionWork| {
                work.attempts.clear();
                work.attempted = 0;
            }) as Alter,
        ),
        ("generation", |work| work.attempts[0].reader_generation = Some("99".into())),
        ("classification", |work| work.attempts[0].connection_use = ReadConnectionUse::FreshConnection),
        ("original outcome", |work| work.attempts[0].phases[1].outcome = ReadConnectionOutcome::Completed),
        ("elapsed", |work| work.attempts[0].phases[1].client_elapsed_ms = Some(1234.0)),
        ("template", |work| work.attempts[0].phases[1].template_id = Some(digest(b"foreign"))),
    ] {
        let mut changed = original.clone();
        alter(&mut changed);
        assert!(changed.is_valid(), "{name}");
        assert!(!changed.follows(&original), "{name}");
    }
}
