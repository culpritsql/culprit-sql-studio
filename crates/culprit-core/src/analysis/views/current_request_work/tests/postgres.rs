use super::{
    ActivityKey, ActivityScopeBasis, CurrentRequestWorkSnapshot, DatabaseIdentity, DefinitionPayload, EngineFact,
    FocusedRequestMembership, NativeActivityIdentity, PayloadUnavailable, SourcePartition, StateSourceCoverage, Unit,
    explain, metric, snapshot, t,
};
use culprit_model::Counter;
use culprit_model::format;
use culprit_postgres_knowledge::facts::PostgresFact;
use culprit_postgres_knowledge::request_work::copy::PostgresCopyWorkObservation;
use culprit_postgres_knowledge::request_work::{PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress};

fn copy() -> CurrentRequestWorkSnapshot {
    let mut input = snapshot();
    input.source = "pg_stat_progress_copy".into();
    input.coverage.source = input.source.clone();
    input.context.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::POSTGRES, "shop", "fixture.invalid", 5432, None)
            .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut input.context.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::POSTGRES;
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2026-11-15T08:00:00.000001Z".into() },
        request: Some(NativeActivityIdentity {
            id: "statement".into(),
            generation: "2026-11-15T09:00:00.000002Z".into(),
        }),
        transaction: None,
    };
    let statement_identity = culprit_postgres_knowledge::family::activity::statement_identity(
        &actor.session.id,
        &actor.session.generation,
        &actor.request.as_ref().unwrap().generation,
    );
    let obs = PostgresCopyWorkObservation {
        observed_at: "2026-11-15T10:00:00.5Z".into(),
        actor,
        database: "shop".into(),
        scope: ActivityScopeBasis::SessionDatabase,
        statement_identity,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        progress: Box::new(PostgresCopyProgress {
            database_oid: "16384".into(),
            relation_oid: "0".into(),
            command: PostgresCopyCommand::To,
            io_type: PostgresCopyIo::Pipe,
            bytes_processed: Some(Counter::new(9_223_372_036_854_775_807)),
            bytes_total: Some(Counter::new(0)),
            tuples_processed: Some(Counter::new(9_007_199_254_740_993)),
            tuples_excluded: Some(Counter::new(0)),
            tuples_skipped: None,
        }),
    };
    input.observations = vec![crate::Observation::engine_sample(
        input.source.as_str(),
        obs.key().unwrap(),
        culprit_postgres_knowledge::facts::PostgresFact::CurrentRequestWork(Box::new(obs)).into(),
    )];
    input
}

fn mutate_copy(input: &mut CurrentRequestWorkSnapshot, f: impl FnOnce(&mut PostgresCopyWorkObservation)) {
    let crate::ObservationBody::Engine(EngineFact::Postgres(PostgresFact::CurrentRequestWork(obs))) =
        &mut input.observations[0].body
    else {
        panic!()
    };
    f(obs);
    if let Ok(key) = obs.key() {
        input.observations[0].key = key;
    }
}

#[test]
fn copy_exact_counts_and_unknown_total_are_not_a_phase_completion_or_temporary_work_diagnosis() {
    let input = copy();
    let report = explain(&input, true).unwrap();
    let point = &report.entries[0];
    for (key, value) in [
        ("view.current_request_work.copy.metric.bytes_processed", "9223372036854775807"),
        ("view.current_request_work.copy.metric.bytes_total", "0"),
        ("view.current_request_work.copy.metric.tuples_processed", "9007199254740993"),
    ] {
        let fact = metric(point, key).unwrap();
        assert_eq!(fact.text.as_deref(), Some(format::digits(value.into()).as_str()));
        assert_eq!(fact.unit, Unit::Text);
    }
    assert!(metric(point, "view.current_request_work.copy.metric.tuples_skipped").is_none());
    assert_eq!(point.explanation, t!("view.current_request_work.copy.entry.query"));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.current_request_work.copy.limit.total")));
    assert!(
        !report.limitations.iter().any(|text| text.as_str() == t!("view.current_request_work.limit.session_database"))
    );
    assert!(!report.limitations.iter().any(|text| text.as_str() == t!("view.current_request_work.limit.temporary")));
    let json = serde_json::to_value(point).unwrap();
    for field in ["phase", "percent", "completed_at", "spill_bytes", "memory_limit", "cause"] {
        assert!(json.get(field).is_none(), "{field}");
    }
}

#[test]
fn a_filtered_or_skipped_tuple_count_remains_separate_and_zero_does_not_mean_success() {
    let mut input = copy();
    mutate_copy(&mut input, |obs| {
        obs.progress.relation_oid = "16420".into();
        obs.progress.tuples_excluded = Some(Counter::new(3));
        obs.progress.tuples_skipped = Some(Counter::new(0));
        obs.progress.bytes_processed = None;
    });
    let report = explain(&input, true).unwrap();
    let point = &report.entries[0];
    assert_eq!(point.explanation, t!("view.current_request_work.copy.entry.table"));
    assert!(metric(point, "view.current_request_work.copy.metric.bytes_processed").is_none());
    assert_eq!(
        metric(point, "view.current_request_work.copy.metric.tuples_excluded").unwrap().text.as_deref(),
        Some("3")
    );
    assert_eq!(
        metric(point, "view.current_request_work.copy.metric.tuples_skipped").unwrap().text.as_deref(),
        Some("0")
    );
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.current_request_work.copy.limit.counters")));
}

#[test]
fn copy_partial_read_keeps_native_membership_and_foreign_engine_or_request_is_rejected() {
    let mut input = copy();
    input.observations.clear();
    let report = explain(&input, false).unwrap();
    assert_eq!(report.native_rows, 1);
    assert_eq!(report.observed_rows, 0);
    assert_eq!(report.membership, FocusedRequestMembership::Observed);
    assert_eq!(report.summary, t!("view.current_request_work.summary.read_gap"));
    assert!(explain(&input, true).is_err());
    let mut input = copy();
    mutate_copy(&mut input, |obs| obs.actor.request.as_mut().unwrap().generation = "2026-11-15T09:00:01Z".into());
    assert!(explain(&input, true).is_err());
}

#[test]
fn copy_empty_and_missing_body_keep_their_declared_source_meaning_without_a_missing_event_claim() {
    let mut input = copy();
    input.observations.clear();
    let missing = explain(&input, false).unwrap();
    assert!(missing.limitations.iter().any(|text| text.as_str() == t!("view.current_request_work.copy.limit.total")));
    input.coverage = StateSourceCoverage::observed(input.source.clone(), 0, false);
    input.result.membership = FocusedRequestMembership::NotObserved;
    let empty = explain(&input, true).unwrap();
    assert_eq!(empty.summary, t!("view.current_request_work.copy.summary.not_observed"));
    assert_ne!(empty.summary, t!("view.current_request_work.summary.not_observed"));
    assert!(empty.limitations.iter().any(|text| text.as_str() == t!("view.current_request_work.copy.limit.scope")));
    input.source = "mysql-current-request-work".into();
    input.coverage.source.clone_from(&input.source);
    assert!(explain(&input, true).is_err(), "another engine's source cannot reinterpret an empty COPY read");
}
