use crate::telemetry::{NativeSessionReadWork, ReadWorkMetrics};
use culprit_model::NativeActivityIdentity;
use culprit_model::plan::digest;
use culprit_mssql::resources::session_read::{
    MssqlSessionReadInterval, MssqlSessionReadPoint, NativeReadSettlement, NativeReadWorkIssue,
    qualification::accounting::{MssqlQualificationReadWork, ReadPhaseAccounting, RecordedSessionWork},
};
use culprit_protocol::SourceWorkState;
use culprit_protocol::{CollectionBudget, CollectionStop};
use culprit_protocol::{MAX_READ_CONNECTION_ATTEMPTS, MAX_READ_CONNECTION_PHASES};
use culprit_protocol::{
    ReadConnectionAttempt, ReadConnectionOutcome, ReadConnectionPhase, ReadConnectionStage, ReadConnectionUse,
    ReadConnectionWork, ReadQueryMetrics,
};

fn failure() -> ReadConnectionOutcome {
    ReadConnectionOutcome::Failed { code: culprit_model::error::ErrorCode::ConnectionFailed, native_code: None }
}
fn phase_entry(stage: ReadConnectionStage, outcome: ReadConnectionOutcome) -> ReadConnectionPhase {
    ReadConnectionPhase {
        stage,
        template_id: None,
        outcome,
        client_started_at: "2026-11-23T01:00:00Z".into(),
        client_finished_at: Some("2026-11-23T01:00:01Z".into()),
        client_elapsed_ms: Some(1.0),
    }
}
fn empty_read_metrics() -> ReadWorkMetrics {
    ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        templates: vec![],
        native_session_work: None,
    }
}
fn failed_roster(count: usize) -> ReadWorkMetrics {
    let retained = count.min(MAX_READ_CONNECTION_ATTEMPTS);
    let omitted = count - retained;
    let attempts = (0..retained)
        .map(|index| ReadConnectionAttempt {
            ordinal: (index + 1) as u32,
            connection_use: ReadConnectionUse::FreshConnection,
            reader_generation: None,
            phases: vec![
                phase_entry(ReadConnectionStage::Acquire, failure()),
                phase_entry(ReadConnectionStage::RouteSelection, ReadConnectionOutcome::Completed),
                phase_entry(ReadConnectionStage::Transport, failure()),
            ],
            omitted_phases: 0,
        })
        .collect();
    let mut metrics = empty_read_metrics();
    if count > 0 {
        metrics.connection_work = Some(Box::new(ReadConnectionWork {
            attempted: count as u32,
            omitted_attempts: omitted as u32,
            omitted_phases: (omitted * 3) as u32,
            active_phases: 0,
            unconfirmed_phases: 0,
            attempts,
        }));
    }
    metrics
}
fn unavailable_native() -> NativeSessionReadWork {
    crate::telemetry::NativeSessionReadWork::from(RecordedSessionWork {
        qualification_work: None,
        settlement: NativeReadSettlement::Quiescent,
        issue: Some(NativeReadWorkIssue::NativeScopeUnqualified),
        interval: None,
    })
}
fn add_phase(metrics: &mut ReadWorkMetrics, stage: ReadConnectionStage, outcome: ReadConnectionOutcome) {
    let attempt = &mut metrics.connection_work.as_mut().unwrap().attempts[0];
    let mut phase = attempt.phases.last().unwrap().clone();
    phase.stage = stage;
    phase.template_id = (stage == ReadConnectionStage::FirstQuery).then(|| digest(b"first-query"));
    phase.outcome = outcome;
    attempt.phases.push(phase);
}

#[test]
fn complete_failed_fresh_acquisitions_need_no_dispatched_work_or_native_counter_record() {
    for count in [1, MAX_READ_CONNECTION_ATTEMPTS] {
        for native in [None, Some(Box::new(unavailable_native()))] {
            let mut metrics = failed_roster(count);
            metrics.native_session_work = native;
            let original = metrics.clone();
            assert!(metrics.is_valid());
            assert!(metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
            assert_eq!(metrics, original, "the proof cannot rewrite metrics or a native accounting issue");
            let replay: ReadWorkMetrics = serde_json::from_slice(&serde_json::to_vec(&metrics).unwrap()).unwrap();
            assert_eq!(replay, metrics);
            assert!(replay.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
        }
    }
}

#[test]
fn the_actual_source_owner_must_positively_confirm_quiescence() {
    let metrics = failed_roster(1);
    for settlement in [SourceWorkState::NotStarted, SourceWorkState::Active, SourceWorkState::Unconfirmed] {
        assert!(!metrics.proves_pre_dispatch_connection_failure(settlement), "{settlement:?}");
    }
}

#[test]
fn every_acquisition_must_be_fresh_failed_and_without_an_acquired_reader() {
    type Alter = fn(&mut ReadConnectionAttempt);
    for (name, alter) in [
        (
            "unknown use",
            (|attempt: &mut ReadConnectionAttempt| attempt.connection_use = ReadConnectionUse::Unknown) as Alter,
        ),
        ("reuse", |attempt| {
            attempt.connection_use = ReadConnectionUse::AuthenticatedReuse;
            attempt.phases.truncate(1);
        }),
        ("generation", |attempt| attempt.reader_generation = Some("1".into())),
        ("completed", |attempt| attempt.phases[0].outcome = ReadConnectionOutcome::Completed),
        ("stopped", |attempt| {
            attempt.phases[0].outcome = ReadConnectionOutcome::Stopped { reason: CollectionStop::Cancelled }
        }),
        ("malformed", |attempt| attempt.ordinal = 0),
    ] {
        let mut metrics = failed_roster(2);
        alter(&mut metrics.connection_work.as_mut().unwrap().attempts[1]);
        assert_eq!(metrics.is_valid(), name != "malformed", "{name}");
        assert!(!metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent), "{name}");
    }
}

#[test]
fn completed_login_setup_query_and_redirect_are_not_pre_dispatch_failure_proof() {
    for (stage, outcome) in [
        (ReadConnectionStage::HandshakeAndLogin, ReadConnectionOutcome::Completed),
        (ReadConnectionStage::HandshakeAndLogin, ReadConnectionOutcome::Redirected),
        (ReadConnectionStage::SessionSetup, failure()),
        (ReadConnectionStage::SessionSetup, ReadConnectionOutcome::Completed),
        (ReadConnectionStage::FirstQuery, failure()),
    ] {
        let mut metrics = failed_roster(1);
        add_phase(&mut metrics, stage, outcome);
        if stage == ReadConnectionStage::FirstQuery {
            let attempt = &mut metrics.connection_work.as_mut().unwrap().attempts[0];
            attempt.reader_generation = Some("1".into());
            attempt.phases[0].outcome = ReadConnectionOutcome::Completed;
        }
        assert!(metrics.is_valid(), "{stage:?}");
        assert!(!metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent), "{stage:?}");
    }
    let mut abandoned = failed_roster(1);
    let stopped = ReadConnectionOutcome::Stopped { reason: CollectionStop::Cancelled };
    add_phase(&mut abandoned, ReadConnectionStage::HandshakeAndLogin, stopped);
    assert!(abandoned.is_valid());
    assert!(abandoned.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent), "a login is no statement");
    let mut failed_login = failed_roster(1);
    add_phase(&mut failed_login, ReadConnectionStage::HandshakeAndLogin, failure());
    assert!(failed_login.is_valid());
    assert!(failed_login.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(mut native),
    )) = unavailable_native()
    else {
        unreachable!()
    };
    native.settlement = NativeReadSettlement::Unconfirmed;
    failed_login.native_session_work = Some(Box::new(crate::telemetry::NativeSessionReadWork::Engine(
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(native)),
    )));
    assert!(!failed_login.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
}

#[test]
fn omitted_active_unconfirmed_and_absent_connection_observations_are_not_complete_proof() {
    let mut missing = failed_roster(1);
    missing.connection_work = None;
    assert!(!missing.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    assert!(!failed_roster(0).proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    let omitted = failed_roster(MAX_READ_CONNECTION_ATTEMPTS + 1);
    assert!(omitted.is_valid());
    assert!(!omitted.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));

    let mut pending = failed_roster(1);
    {
        let work = pending.connection_work.as_mut().unwrap();
        work.active_phases = 1;
        work.attempts[0].phases.truncate(1);
        work.attempts[0].phases[0].outcome = ReadConnectionOutcome::Pending;
        work.attempts[0].phases[0].client_finished_at = None;
        work.attempts[0].phases[0].client_elapsed_ms = None;
    }
    assert!(pending.is_valid());
    assert!(!pending.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));

    let mut unconfirmed = failed_roster(1);
    {
        let work = unconfirmed.connection_work.as_mut().unwrap();
        work.unconfirmed_phases = 1;
        work.attempts[0].phases.truncate(1);
        work.attempts[0].phases[0].outcome = ReadConnectionOutcome::Unconfirmed;
    }
    assert!(unconfirmed.is_valid());
    assert!(!unconfirmed.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));

    let mut omitted_phases = failed_roster(1);
    {
        let work = omitted_phases.connection_work.as_mut().unwrap();
        work.omitted_phases = 2;
        work.attempts[0].omitted_phases = 2;
        while work.attempts[0].phases.len() < MAX_READ_CONNECTION_PHASES {
            work.attempts[0]
                .phases
                .push(phase_entry(ReadConnectionStage::RouteSelection, ReadConnectionOutcome::Completed));
        }
    }
    assert!(omitted_phases.is_valid());
    assert!(!omitted_phases.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
}

#[test]
fn any_dispatched_active_or_untracked_read_work_withholds_the_proof() {
    let mut active = failed_roster(1);
    active.active_tasks = 1;
    assert!(!active.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    let mut untracked = failed_roster(1);
    untracked.untracked_tasks = 1;
    assert!(!untracked.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    let grammar = culprit_portable_roster::builtin_roster()
        .require(&culprit_portable_roster::engine_ids::MSSQL)
        .unwrap()
        .grammar();
    let mut dispatched = empty_read_metrics();
    dispatched.templates.push(ReadQueryMetrics {
        template_id: digest(b"SELECT /* culprit */ @p"),
        statement: culprit_model::plan::DefinitionPayload::sql_with_grammar("SELECT /* culprit */ 1", grammar),
        completed_tasks: 1,
        failures: 0,
        timeouts: 0,
        cancellations: 0,
        unconfirmed_cancellations: 0,
        stop_causes: vec![],
        rows_decoded: culprit_model::Counter::new(0),
        charged_value_bytes: culprit_model::Counter::new(0),
        client_elapsed_ms: 0.0,
        slowest: None,
    });
    dispatched.connection_work = failed_roster(1).connection_work;
    assert!(dispatched.is_valid());
    assert!(!dispatched.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
}

#[test]
fn unavailable_native_work_must_not_hide_intervals_qualification_or_another_unknown_state() {
    for issue in [
        NativeReadWorkIssue::MissingSession,
        NativeReadWorkIssue::MissingCounters,
        NativeReadWorkIssue::InvalidObservation,
        NativeReadWorkIssue::SourceChanged,
        NativeReadWorkIssue::SessionChanged,
        NativeReadWorkIssue::ConnectionChanged,
        NativeReadWorkIssue::CounterDecreased,
        NativeReadWorkIssue::ClockChanged,
        NativeReadWorkIssue::MissingFinalObservation,
    ] {
        let mut metrics = failed_roster(1);
        let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlSessionReadWork(mut native),
        )) = unavailable_native()
        else {
            unreachable!()
        };
        native.issue = Some(issue);
        metrics.native_session_work = Some(Box::new(crate::telemetry::NativeSessionReadWork::Engine(
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(native)),
        )));
        assert!(metrics.is_valid());
        assert!(!metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent), "{issue:?}");
    }
    for settlement in [NativeReadSettlement::Pending, NativeReadSettlement::Unconfirmed] {
        let mut metrics = failed_roster(1);
        let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlSessionReadWork(mut native),
        )) = unavailable_native()
        else {
            unreachable!()
        };
        native.settlement = settlement;
        metrics.native_session_work = Some(Box::new(crate::telemetry::NativeSessionReadWork::Engine(
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(native)),
        )));
        assert!(!metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
    }
    let mut metrics = failed_roster(1);
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(mut native),
    )) = unavailable_native()
    else {
        unreachable!()
    };
    let mut context = crate::telemetry::native_read_context::tests::read_context();
    context.observed_until = context.observed_from.clone();
    native.interval = Some(Box::new(MssqlSessionReadInterval {
        context,
        session: NativeActivityIdentity { id: "71".into(), generation: "2020-01-01T10:00:00.0030000".into() },
        reader_generation: "1".into(),
        initial: MssqlSessionReadPoint {
            query_ordinal: 0,
            cpu_ms: None,
            reads: None,
            logical_reads: None,
            dirty_marks: None,
            memory_pages: None,
        },
        latest: None,
    }));
    metrics.native_session_work = Some(Box::new(crate::telemetry::NativeSessionReadWork::Engine(
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(native)),
    )));
    assert!(metrics.is_valid());
    assert!(!metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));

    let empty = culprit_protocol::read_metrics::ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: Default::default(),
        templates: vec![],
        native_session_work: None,
    };
    let phase =
        || ReadPhaseAccounting { queries: 0, metrics: Box::new(empty.clone()), session_setup: Box::new(empty.clone()) };
    let crate::telemetry::NativeSessionReadWork::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::MssqlSessionReadWork(mut native),
    )) = unavailable_native()
    else {
        unreachable!()
    };
    native.qualification_work = Some(Box::new(MssqlQualificationReadWork {
        aggregate_budget: CollectionBudget::default(),
        preparation: phase(),
        observer: phase(),
    }));
    metrics.native_session_work = Some(Box::new(crate::telemetry::NativeSessionReadWork::Engine(
        crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlSessionReadWork(native)),
    )));
    assert!(metrics.is_valid());
    assert!(!metrics.proves_pre_dispatch_connection_failure(SourceWorkState::Quiescent));
}
