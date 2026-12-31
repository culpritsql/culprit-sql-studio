use super::{SourceOutcome, explain, primary_source, t};
use crate::facts::{EngineFact, MssqlFact};
use culprit_model::SourceState;
use culprit_model::plan::{ActivityClient, DefinitionPayload, PayloadUnavailable};
use culprit_mssql::event_files::played::{FileServer, Happened};
use culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot;
use culprit_mssql::scan::areas::native_failures::collect_from;
use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use culprit_mysql_knowledge::facts::MysqlFact;
use culprit_mysql_knowledge::native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot};
use culprit_postgres_knowledge::facts::PostgresFact;
use culprit_postgres_knowledge::native_failures::{PostgresLogFailureObservation, PostgresLogFailuresSnapshot};

fn row(position: u32, code: Option<&str>) -> MysqlErrorLogObservation {
    MysqlErrorLogObservation {
        position,
        logged_at: "2020-01-01T01:02:03.000001Z".into(),
        thread_id: Some("18446744073709551615".into()),
        priority: "Warning".into(),
        error_code: code.map(str::to_owned),
        subsystem: Some("Server".into()),
        message: Some("private text says out of memory and names a query".into()),
    }
}

fn mysql_evidence(rows: Vec<MysqlErrorLogObservation>) -> EngineFact {
    EngineFact::Mysql(MysqlFact::ErrorLog(Box::new(MysqlErrorLogSnapshot {
        source: "native-failures".into(),
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:01Z".into(),
        resource: None,
        observations: rows,
    })))
}

fn postgres_evidence(rows: Vec<PostgresLogFailureObservation>) -> EngineFact {
    EngineFact::Postgres(PostgresFact::LogFailures(Box::new(PostgresLogFailuresSnapshot {
        source: "native-failures".into(),
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:01Z".into(),
        resource: None,
        observations: rows,
    })))
}

fn mssql_evidence(rows: Vec<MssqlExtendedEventObservation>) -> EngineFact {
    EngineFact::Mssql(MssqlFact::ExtendedEvents(Box::new(MssqlExtendedEventsSnapshot {
        source: "native-failures".into(),
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:01Z".into(),
        resource: None,
        observations: rows,
    })))
}

fn source(evidence: &EngineFact, state: SourceState) -> SourceOutcome {
    SourceOutcome {
        source: culprit_model::SourceId::parse(primary_source(evidence).unwrap()).unwrap(),
        state,
        reason: None,
    }
}

#[test]
fn empty_unowned_log_batches_still_require_the_native_event_owner() {
    fn check<Event: culprit_model::native_failures::NativeFailureEvent>(owner: culprit_model::EngineId) {
        let batch = culprit_model::native_failures::NativeFailureBatch::<Event>::from_observations(
            "native-failures".into(),
            "2026-11-13T10:00:00Z".into(),
            "2026-11-13T10:00:01Z".into(),
            None,
            Vec::new(),
        )
        .unwrap();
        let claims = culprit_model::OwnerVisitor::collect(&batch).unwrap();
        assert_eq!(claims.owners(), &[owner]);
    }
    check::<MysqlErrorLogObservation>(culprit_mysql_knowledge::ID);
    check::<PostgresLogFailureObservation>(culprit_postgres_knowledge::ID);
    check::<MssqlExtendedEventObservation>(culprit_mssql::ID);
}

#[test]
fn exact_native_codes_select_the_documented_cases_without_message_priority_or_client_code_inference() {
    let cases = [
        (Some("MY-010935"), t!("view.native_failures.cause.allocation.title")),
        (Some("MY-010934"), t!("view.native_failures.cause.resources.title")),
        (Some("MY-013131"), t!("view.native_failures.cause.sort.title")),
        (Some("1037"), t!("view.native_failures.cause.unknown.code_title", code = "1037")),
        (Some("MY-999999"), t!("view.native_failures.cause.unknown.code_title", code = "MY-999999")),
        (None, t!("view.native_failures.cause.unknown.title")),
    ];
    for (code, title) in cases {
        let evidence = mysql_evidence(vec![row(0, code)]);
        let report = explain(&evidence, None).unwrap();
        assert_eq!(report.entries[0].title, title);
        assert!(!report.entries[0].investigation.is_empty());
        assert!(!serde_json::to_string(&report).unwrap().contains("private text"));
    }
}

#[test]
fn retained_diagnostics_preserve_duplicate_positions_order_and_older_utc_events_without_incident_claims() {
    let evidence = mysql_evidence(vec![row(8, Some("MY-010935")), row(2, Some("MY-010935"))]);
    let report = explain(&evidence, Some(&source(&evidence, SourceState::Collected))).unwrap();
    assert_eq!(report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), [8, 2]);
    assert_eq!(report.summary, t!("view.native_failures.summary.retained", n = 2, count = "2"));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.native_failures.limit.coverage")));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.native_failures.limit.attribution")));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.memory_failures.limit.unowned")));
}

#[test]
fn partial_unavailable_empty_and_unknown_reads_keep_their_actual_qualification() {
    let empty = mysql_evidence(vec![]);
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::NotApplicable, SourceState::Partial] {
        let report = explain(&empty, Some(&source(&empty, state))).unwrap();
        assert_eq!(report.source_state, Some(state));
        assert!(report.entries.is_empty());
        assert_eq!(report.summary, t!("view.native_failures.summary.empty"));
    }
    let evidence = mysql_evidence(vec![row(0, None)]);
    let mut partial = source(&evidence, SourceState::Partial);
    partial.reason = Some(culprit_model::LocalizedText::engine("actual source was bounded"));
    let report = explain(&evidence, Some(&partial)).unwrap();
    assert_eq!(report.source_reason.as_deref(), partial.reason_text());
    assert_eq!(report.entries.len(), 1);
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.memory_failures.limit.source_partial")));
    assert!(
        explain(&evidence, None)
            .unwrap()
            .limitations
            .iter()
            .any(|text| text.as_str() == t!("view.memory_failures.limit.source_unknown"))
    );
}

#[test]
fn duplicate_positions_or_contradictory_source_cannot_become_an_explanation() {
    let mut evidence = mysql_evidence(vec![row(0, Some("MY-010935"))]);
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::NotApplicable] {
        assert!(explain(&evidence, Some(&source(&evidence, state))).is_err());
    }
    let mismatch = SourceOutcome {
        source: culprit_model::SourceId::parse("different-source").expect("a valid source identifier"),
        ..source(&evidence, SourceState::Collected)
    };
    assert!(explain(&evidence, Some(&mismatch)).is_err());
    if let EngineFact::Mysql(MysqlFact::ErrorLog(snap)) = &mut evidence {
        snap.observations.push(snap.observations[0].clone());
    }
    assert!(explain(&evidence, None).is_err());
}

fn postgres_row(position: u32, code: &str) -> PostgresLogFailureObservation {
    PostgresLogFailureObservation {
        position,
        timestamp: "2020-01-01 01:02:03 EET".into(),
        timestamp_utc: None,
        sql_state: code.into(),
        severity: Some("ERROR".into()),
        database: Some("foreign-db".into()),
        process_id: Some("539".into()),
        session_id: Some("5e0be100.21b".into()),
        session_start: Some("2020-01-01 00:00:00 EET".into()),
        session_line_number: Some("7".into()),
        virtual_transaction_id: None,
        transaction_id: None,
        query_id: None,
        leader_process_id: None,
        backend_type: None,
        client: ActivityClient { application: None, user: None, host: None },
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
        deadlock: None,
    }
}

#[test]
fn postgres_native_conditions_select_specific_explanations_without_cancellation_or_memory_cause_inference() {
    for (code, title) in [
        ("53200", t!("view.native_failures.cause.allocation.title")),
        ("40P01", t!("view.native_failures.postgres.deadlock.title")),
        ("57014", t!("view.native_failures.postgres.canceled.title")),
        ("53000", t!("view.native_failures.postgres.resources.title")),
        ("53100", t!("view.native_failures.postgres.disk.title")),
        ("53300", t!("view.native_failures.postgres.connections.title")),
        ("53400", t!("view.native_failures.postgres.configuration.title")),
        ("54001", t!("view.native_failures.postgres.program.title")),
        ("55P03", t!("view.native_failures.postgres.lock.title")),
        ("57P01", t!("view.native_failures.postgres.admin.title")),
        ("57P02", t!("view.native_failures.postgres.crash.title")),
        ("57P03", t!("view.native_failures.postgres.unavailable.title")),
        ("57P04", t!("view.native_failures.postgres.dropped.title")),
        ("57P05", t!("view.native_failures.postgres.idle_session.title")),
        ("25P03", t!("view.native_failures.postgres.idle_transaction.title")),
        ("25P04", t!("view.native_failures.postgres.transaction_timeout.title")),
        ("P0001", t!("view.native_failures.cause.unknown.code_title", code = "P0001")),
    ] {
        let evidence = postgres_evidence(vec![postgres_row(3, code)]);
        let report = explain(&evidence, Some(&source(&evidence, SourceState::Collected))).unwrap();
        assert_eq!(report.entries[0].title, title, "{code}");
        assert!(!report.entries[0].investigation.is_empty());
        assert!(
            report.limitations.iter().any(|text| text.as_str() == t!("view.native_failures.postgres.limit.identity", product = "PostgreSQL"))
        );
        assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.native_failures.postgres.limit.clock")));
        assert!(report.limitations.iter().any(|text| text.as_str() == t!("view.memory_failures.limit.unowned")));
    }
    let cancellation = postgres_evidence(vec![postgres_row(0, "57014")]);
    assert_eq!(
        explain(&cancellation, None).unwrap().entries[0].explanation,
        t!("view.native_failures.postgres.canceled.explanation", product = "PostgreSQL")
    );
}

#[test]
fn postgres_duplicate_rows_foreign_database_context_and_unknown_clocks_remain_retained_observations() {
    let evidence = postgres_evidence(vec![postgres_row(2, "40P01"), postgres_row(8, "40P01")]);
    let report = explain(&evidence, Some(&source(&evidence, SourceState::Partial))).unwrap();
    assert_eq!(report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), [2, 8]);
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert!(
        report.entries.iter().all(|entry| entry.explanation
            == t!("view.native_failures.postgres.deadlock.explanation", product = "PostgreSQL"))
    );
    assert!(!serde_json::to_string(&report).unwrap().contains("foreign-db"), "native rows own affected context once");
}

#[test]
fn native_attention_and_intercepted_informational_errors_never_turn_into_timeout_or_query_cause_verdicts() {
    let mut row = MssqlExtendedEventObservation {
        position: 0,
        kind: MssqlExtendedEventKind::Attention { native_duration: Some("30000000".into()) },
        timestamp: Some("2026-10-25T03:30:00".into()),
        timestamp_utc: None,
        event_sequence: None,
        is_told_elsewhere: false,
        session_id: Some("59".into()),
        request_id: None,
        transaction_id: None,
        database_id: None,
        database: None,
        client: None,
        statement: {
            let engine_id = culprit_portable_roster::engine_ids::MSSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            culprit_model::plan::DefinitionPayload::sql_with_grammar("SELECT 'message-says-timeout'", owner.grammar())
        },
    };
    let first = row.clone();
    row.position = 1;
    row.kind = MssqlExtendedEventKind::ErrorReported {
        number: 50001,
        severity: 10,
        state: 1,
        intercepted: Some(true),
        user_defined: None,
    };
    let evidence = mssql_evidence(vec![first, row]);
    let report = explain(&evidence, Some(&source(&evidence, SourceState::Collected))).unwrap();
    assert_eq!(report.entries[0].explanation, t!("native_logs.mssql.attention.explanation"));
    assert_eq!(report.entries[1].explanation, t!("native_logs.mssql.error.explanation"));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("native_logs.mssql.limit.scope")));
    assert!(report.limitations.iter().any(|text| text.as_str() == t!("native_logs.mssql.unplaced")));
    assert!(!serde_json::to_string(&report).unwrap().contains("message-says-timeout"));
}

#[test]
fn purged_gtid_warning_belongs_to_the_reporting_server_and_identifies_no_channel_on_the_source() {
    for (priority, subsystem, code, confirmed) in [
        ("Warning", "Server", "MY-011809", true),
        ("Warning", "Repl", "MY-011809", false),
        ("Note", "Server", "MY-011809", false),
        ("Error", "Repl", "MY-013114", false),
    ] {
        let mut item = row(0, Some(code));
        item.priority = priority.into();
        item.subsystem = Some(subsystem.into());
        let evidence = mysql_evidence(vec![item]);
        let report = explain(&evidence, None).unwrap();
        assert_eq!(report.entries[0].title == t!("incident.mysql.purged_gtids.source_title"), confirmed);
    }
}

fn mysql_snapshot_with_failures() -> crate::SnapshotDraft {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mysql-demo.json")).unwrap();
    snapshot.set_native_failures_fact(Some(mysql_evidence(vec![row(2, None)]))).unwrap();
    snapshot
}

#[test]
fn replacing_native_failures_with_another_engines_read_preserves_the_original() {
    let mut snapshot = mysql_snapshot_with_failures();
    let saved = snapshot.observations.clone();
    assert!(snapshot.set_native_failures_fact(Some(postgres_evidence(vec![]))).is_err());
    assert_eq!(snapshot.observations, saved);
}

#[test]
fn clearing_another_engines_failure_slot_cannot_erase_the_current_read() {
    let mut snapshot = mysql_snapshot_with_failures();
    let saved = snapshot.observations.clone();
    assert!(culprit_mssql::facts::scan::set_extended_events(&mut snapshot, None).is_err());
    assert_eq!(snapshot.observations, saved);
}

#[test]
fn a_draft_never_lends_a_foreign_failure_read_before_admission() {
    let mut snapshot = mysql_snapshot_with_failures();
    snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(snapshot.native_failures_fact().is_err());
    assert!(culprit_mysql_knowledge::facts::scan::error_log(&snapshot).is_none());
}

#[test]
fn native_failure_snapshots_require_a_single_unambiguous_source_envelope() {
    let mut snapshot = mysql_snapshot_with_failures();
    let first = snapshot.observations.last().unwrap().clone();
    assert!(snapshot.checked_pair().is_ok());

    let saved = snapshot.observations.clone();
    assert!(snapshot.set_jobs_fact(Some(mysql_evidence(vec![]))).is_err());
    assert_eq!(snapshot.observations, saved);
    let mut relabelled = snapshot.clone();
    relabelled.observations.last_mut().unwrap().source = "different-source".into();
    assert!(relabelled.checked_pair().is_err());
    assert!(relabelled.native_failures_fact().is_err());

    snapshot.set_native_failures_fact(Some(mysql_evidence(vec![row(3, None)]))).unwrap();
    snapshot.observations.push(first);
    for _ in 0..2 {
        assert!(snapshot.checked_pair().is_err());
        assert!(snapshot.native_failures_fact().is_err());
        snapshot.observations.reverse();
    }
}

#[test]
fn a_shared_failure_read_names_the_same_source_as_its_observation() {
    const READER: &str = "failure-reader-01";
    let roster = culprit_portable_roster::builtin_roster();
    let cases = [
        (include_str!("../../../../../../fixtures/mysql-demo.json"), mysql_evidence(vec![])),
        (include_str!("../../../../../../fixtures/postgres-demo.json"), postgres_evidence(vec![])),
        (include_str!("../../../../../../fixtures/mssql-demo.json"), mssql_evidence(vec![])),
    ];
    for (fixture, mut fact) in cases {
        match &mut fact {
            EngineFact::Mysql(MysqlFact::ErrorLog(read)) => read.source = READER.into(),
            EngineFact::Postgres(PostgresFact::LogFailures(read)) => read.source = READER.into(),
            EngineFact::Mssql(MssqlFact::ExtendedEvents(read)) => read.source = READER.into(),
            _ => panic!("a native failure fixture must be a failure read"),
        }
        assert!(fact.is_valid_native_failures_read());
        let mut original: crate::SnapshotDraft = serde_json::from_str(fixture).unwrap();
        original.set_native_failures_fact(Some(fact.clone())).unwrap();

        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        let retained = shared.native_failures_fact().unwrap().unwrap();
        assert!(retained.is_valid_native_failures_read());
        let label = primary_source(retained).unwrap();
        assert_eq!(label, READER);
        assert!(shared.observations.iter().any(|row| row.source == label && row.body.engine_fact() == Some(retained)));
        assert_eq!(original.native_failures_fact().unwrap(), Some(&fact));
    }
}

/// The report about a server whose event files gave no failure.
async fn report_without_failures(mut server: FileServer) -> super::RetainedFailureReport {
    let (found, coverage) = collect_from(&mut server, "sql.fixture.invalid", 1433).await;
    let evidence = EngineFact::Mssql(MssqlFact::ExtendedEvents(Box::new(found.unwrap())));
    let source = coverage.outcomes().into_iter().find(|it| Some(&*it.source) == primary_source(&evidence)).unwrap();
    explain(&evidence, Some(&source)).unwrap()
}

/// Both lists are empty, so only the words tell a server without failures from one that takes too long to open its files.
/// This goes the whole way, from the answer of the server to the report.
#[tokio::test]
async fn a_read_without_time_for_any_event_never_looks_like_a_server_without_failures() {
    let mut server = FileServer::new("2020-01-01T06:00:00Z");
    server.begin_file();
    let everything = report_without_failures(server).await;
    let mut server = FileServer::new("2020-01-01T06:00:00Z");
    let at = server.now;
    server.write(vec![Happened::error(at, 701)]);
    server.opening = 2 * server.statement_limit;
    let nothing = report_without_failures(server).await;
    assert!(everything.entries.is_empty() && nothing.entries.is_empty());
    assert_eq!((everything.source_state, everything.source_reason), (Some(SourceState::Empty), None));
    assert_eq!(nothing.source_state, Some(SourceState::Partial));
    let why = nothing.source_reason.unwrap();
    assert!(why.contains("enough time to read") && why.contains("its newest entries can be missing"), "{why}");
    let is_part = |report: &[culprit_model::i18n::ReportText]| {
        report.iter().any(|text| text.as_str() == t!("view.memory_failures.limit.source_partial"))
    };
    assert!(is_part(&nothing.limitations) && !is_part(&everything.limitations));
}
