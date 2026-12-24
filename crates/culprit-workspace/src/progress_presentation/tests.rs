use super::*;
use culprit_core::telemetry::*;
use culprit_model::{
    actual::{NodeProgress, NodeState},
    identity::DatabaseIdentity,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::activity::SessionProgressContext;
use culprit_protocol::{NativeReadContext, SourcePartition};

#[test]
fn native_request_count_is_reexplained_exactly_and_provider_derived_text_is_never_authority() {
    let mut input = QueryProgress::unobserved("42", engine_ids::MSSQL, "2020-01-01T12:00:01Z".into());
    input.running = Some(true);
    input.page_server_reads = Some("9007199254740993".into());
    let mut stale = culprit_mssql::query_store::page_server_reads::report::explain_request("0").unwrap();
    stale.summary = "STALE-PROVIDER-DERIVED-CANARY".into();
    input.page_server_reads_report = Some(Box::new(stale));
    let output = present(input.clone()).unwrap();
    assert_eq!(output.page_server_reads.as_deref(), Some("9007199254740993"));
    let report = output.page_server_reads_report.unwrap();
    assert_eq!(
        report.metrics[0].text.as_deref(),
        Some(culprit_model::format::digits("9007199254740993".into()).as_str())
    );
    assert!(!report.summary.contains("STALE-PROVIDER"));
    input.page_server_reads = None;
    assert!(present(input.clone()).unwrap().page_server_reads_report.is_none());
    input.page_server_reads = Some("9223372036854775808".into());
    assert!(present(input).is_err());
}

#[test]
fn unavailable_idle_and_independent_session_points_cannot_supply_request_page_counts() {
    for running in [None, Some(false)] {
        let mut input = QueryProgress::unobserved("42", engine_ids::MSSQL, "2020-01-01T12:00:01Z".into());
        input.running = running;
        input.page_server_reads = Some("0".into());
        let output = present(input).unwrap();
        assert!(output.page_server_reads.is_none() && output.page_server_reads_report.is_none());
    }
    let mut input = QueryProgress::unobserved("42", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
    input.running = Some(true);
    input.session_context = Some(Box::new(session_point()));
    input.page_server_reads = Some("9371".into());
    let output = present(input).unwrap();
    assert!(output.page_server_reads.is_none() && output.page_server_reads_report.is_none());
}

#[test]
fn a_running_request_cannot_publish_another_engines_page_counts_or_unverified_row_progress() {
    use culprit_protocol::query_progress::StatementEstimate;
    let mut input = QueryProgress::unobserved("42", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
    input.running = Some(true);
    input.page_server_reads = Some("9007199254740993".into());
    assert!(present(input.clone()).is_err());
    input.page_server_reads = None;
    input.estimate = Some(StatementEstimate::OperatorRows { fraction: 0.9 });
    input.hot_node = Some(7);
    let output = present(input.clone()).unwrap();
    assert!(output.estimate.is_none() && output.hot_node.is_none());
    for fraction in [-1.0, f64::NAN, 1.01] {
        input.estimate = Some(StatementEstimate::Command { fraction, basis: "command".into() });
        assert!(present(input.clone()).is_err());
    }
}

fn session_point() -> SessionProgressContext {
    SessionProgressContext {
        source: "information_schema.PROCESSLIST".into(),
        context: NativeReadContext {
            target: DatabaseIdentity::server(engine_ids::MYSQL, "db", "owned.invalid", 3306, None).into(),
            partition: SourcePartition::InstanceLocal { member: None, epoch: None },
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: None,
        },
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        session: "42".into(),
        database: "db".into(),
    }
}

fn stale_node() -> NodeProgress {
    NodeProgress {
        node_id: 0,
        state: NodeState::Running,
        rows: Some(1.0),
        est_rows: Some(10.0),
        elapsed_ms: None,
        cpu_ms: None,
        logical_reads: None,
        fraction: None,
        over_estimate: None,
    }
}

#[test]
fn unavailable_progress_remains_unknown_and_cannot_retain_a_previous_request_cache_or_nodes() {
    let mut input = QueryProgress::unobserved("42", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
    input.request_key = Some("previous-native-request".into());
    input.nodes.push(stale_node());
    let output = present(input).unwrap();
    assert_eq!(output.running, None);
    assert_eq!(output.request_key, None);
    assert!(output.nodes.is_empty() && output.plan.is_none());
}

#[test]
fn independent_session_data_never_inherits_request_authority_or_whole_statement_progress() {
    let mut input = QueryProgress::unobserved("42", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
    input.running = Some(true);
    input.session_context = Some(Box::new(session_point()));
    input.request_key = Some("borrowed-request-key".into());
    assert_eq!(present(input.clone()).unwrap().request_key, None);
    input.nodes.push(stale_node());
    assert!(present(input.clone()).is_err());
    input.nodes.clear();
    input.estimate = Some(culprit_protocol::query_progress::StatementEstimate::OperatorRows { fraction: 0.5 });
    assert!(present(input.clone()).is_err());
    input.estimate = None;
    input.session_context.as_mut().unwrap().database = "another-db".into();
    assert!(present(input).is_err());
}

#[test]
fn independent_native_session_cannot_be_presented_as_a_different_session() {
    let mut input = QueryProgress::unobserved("43", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
    input.running = Some(true);
    input.session_context = Some(Box::new(session_point()));
    assert!(present(input).is_err());
}

#[test]
fn native_current_work_cannot_supply_another_displayed_sessions_report_or_cache() {
    let (source, records) =
        crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0);
    let (profile, snapshot, result) = source.observation.current_request_work_result().unwrap();
    let [TelemetryRecord::Operational(obs)] = records.as_slice() else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_core::facts::MysqlFact::CurrentRequestWork(point),
    )) = &obs.body
    else {
        panic!()
    };
    let native_session = &point.actor.session;
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&source.target.engine()).unwrap();
    let session = owner.spec().live_session_id(&native_session.id, &native_session.generation);
    let mut input = QueryProgress::unobserved(&session, engine_ids::MYSQL, snapshot.observed_until.clone());
    input.running = Some(true);
    input.current_work = Some(Box::new(CurrentRequestWorkSnapshot {
        profile,
        source: source.source.clone(),
        context: result.read_context(&source, snapshot),
        coverage: snapshot.sources[0].clone(),
        result: result.clone(),
        observations: vec![obs.clone()],
    }));
    let output = present(input.clone()).unwrap();
    assert!(output.current_work_report.is_some() && output.request_key.is_some());
    input.session = format!("{session}0");
    assert!(present(input).is_err());
}
