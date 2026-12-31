use super::*;
use clap::Parser;

#[test]
fn local_overhead_accepts_only_an_explicit_outbox_and_observation_without_source_or_archive_configuration() {
    let cli = crate::Cli::try_parse_from([
        "culprit",
        "collect",
        "outbox",
        "overhead",
        "local-outbox",
        "aabbccddeeff00112233445566778899",
        "--json",
    ])
    .unwrap();
    let crate::Command::Collect(crate::collect_cmd::CollectCommand::Outbox(OutboxCommand::Overhead {
        directory,
        observation,
    })) = cli.command
    else {
        panic!("local overhead command")
    };
    assert_eq!(directory, PathBuf::from("local-outbox"));
    assert_eq!(observation, "aabbccddeeff00112233445566778899");
    for forbidden in ["--config", "--connection", "--with-recovery-payloads", "--source-quiescent"] {
        assert!(
            crate::Cli::try_parse_from([
                "culprit",
                "collect",
                "outbox",
                "overhead",
                "local-outbox",
                "capture",
                forbidden,
                "private-config"
            ])
            .is_err()
        );
    }
    assert!(crate::Cli::try_parse_from(["culprit", "collect", "outbox", "overhead", "local-outbox"]).is_err());
}

#[test]
fn local_overhead_uses_the_shared_safe_json_and_human_formatter_without_exporting_original_native_sql() {
    use culprit_core::{SourceOverheadEvidence, telemetry::*};
    use culprit_model::{
        CaptureIdentity,
        error_detail::CollectionStop,
        plan::{DefinitionPayload, REDACTION_VERSION, digest},
    };
    use culprit_protocol::{CollectionStatus, ReadQueryMetrics};
    let private = "Authorization: Bearer private-collector-credential /private/native-route original_activity_query";
    let evidence = SourceOverheadEvidence {
        capture: CaptureIdentity { observation_id: "a".repeat(32), revision: None },
        engine: None,
        source: None,
        status: CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed),
        started_at: "2020-01-01T00:00:00Z".into(),
        finished_at: Some("2020-01-01T00:00:01Z".into()),
        source_queries: Some(1),
        read_metrics: Some(ReadWorkMetrics {
            connection_work: None,
            native_session_work: None,
            active_tasks: 1,
            untracked_tasks: 1,
            measured_loads: Default::default(),
            templates: vec![ReadQueryMetrics {
                template_id: digest(b"exact source template"),
                statement: DefinitionPayload::Available {
                    text: private.into(),
                    sha256: culprit_model::Digest::sha256(private.as_bytes()),
                    redaction_version: REDACTION_VERSION,
                    recompile_on_execution: None,
                    is_cut: false,
                },
                completed_tasks: 1,
                failures: 1,
                timeouts: 0,
                cancellations: 1,
                unconfirmed_cancellations: 1,
                stop_causes: vec![],
                rows_decoded: culprit_model::Counter::new(9_007_199_254_740_993),
                charged_value_bytes: culprit_model::Counter::new(18_446_744_073_709_551_615),
                client_elapsed_ms: 125.0,
                slowest: None,
            }],
        }),
    };
    let report = culprit_core::analysis::source_overhead::explain(&evidence).unwrap();
    let json = encode(&report).unwrap().to_string();
    let text = culprit_workspace::presentation::native::source_overhead(&report);
    for output in [&json, &text] {
        assert!(output.contains("9007199254740993"));
        assert!(output.contains("18446744073709551615"));
        assert!(output.contains(&digest(b"exact source template")));
        for canary in [private, "private-collector-credential", "native-route", "original_activity_query"] {
            assert!(!output.contains(canary));
        }
    }
    assert!(json.contains("cancellation-unconfirmed"));
    assert_eq!(report.evidence.engine, None);
    assert_eq!(report.evidence.read_metrics.as_ref().unwrap().active_tasks, 1);
}

#[test]
fn discard_requires_the_local_outbox_and_capture_id() {
    let args = ["culprit", "collect", "outbox", "discard", "local-outbox", "capture-id"];
    let command = crate::Cli::try_parse_from(args).unwrap().command;
    let crate::Command::Collect(crate::collect_cmd::CollectCommand::Outbox(OutboxCommand::Discard {
        directory,
        observation,
        quarantined: false,
    })) = command
    else {
        panic!("discard command")
    };
    assert_eq!(directory, PathBuf::from("local-outbox"));
    assert_eq!(observation, "capture-id");
    assert!(crate::Cli::try_parse_from(&args[..5]).is_err());
}

#[test]
fn the_status_names_every_capture_that_waits_for_an_operator_and_why() {
    let lines = |state, source_work| {
        let capture = culprit_model::CaptureIdentity { observation_id: "aabb".into(), revision: None };
        let entry = OutboxEntry {
            capture,
            connection: "orders".into(),
            request: (),
            state,
            source_work,
            charged_bytes: 0,
            problem: None,
            quarantine_rule: None,
            quarantined_at: None,
        };
        held_lines(&entry).collect::<Vec<_>>()
    };
    let quarantined = "Capture aabb of orders is quarantined. Rule: no recorded rule.".to_owned();
    let unconfirmed = "Capture aabb of orders: its database work isn't confirmed to have stopped.".to_owned();
    let (failed, stopped) = (OutboxCaptureState::Quarantined, OutboxCaptureState::Interrupted);
    assert_eq!(lines(failed, SourceWorkState::Quiescent), std::slice::from_ref(&quarantined));
    assert_eq!(lines(stopped, SourceWorkState::Unconfirmed), std::slice::from_ref(&unconfirmed));
    assert_eq!(lines(failed, SourceWorkState::Unconfirmed), [quarantined, unconfirmed]);
    assert_eq!(lines(stopped, SourceWorkState::Quiescent), [""; 0]);
}

#[test]
fn the_status_says_in_one_line_what_failed_in_each_stage() {
    use culprit_protocol::{FailedPiece, FailedStage};
    let example =
        Some(FailedPiece { piece: "a-sample".into(), connection: None, read_at: None, rule: "test.rule".into() });
    let failed =
        FailedStage { stage: "analysis".into(), resting: 2, given_up_today: 1, given_up: 9, ..Default::default() };
    assert_eq!(failed_work_sentence(&failed), None, "it says nothing without an example");
    let failed = FailedStage { example, ..failed };
    let line = failed_work_sentence(&failed).unwrap();
    assert!(line.contains("`analysis`: 2 to be tried again, 1 given up today. One of them is a-sample, at test.rule"));
    let line = failed_work_sentence(&FailedStage { broken: Some("test.other".into()), ..failed }).unwrap();
    assert!(line.contains("`analysis` fails at test.other"), "{line}");
}

/// The command only sees the outbox, so the collector has left the list there.
#[test]
fn the_status_names_the_databases_that_nobody_has_read_and_the_pools_that_rest() {
    let unread = culprit_protocol::UnreadDatabase {
        target: "orders".into(),
        connection: "orders".into(),
        missing: culprit_protocol::MissingRead::Everything,
        incidents_unseen: true,
        since_ms: 0,
        cause: Some(culprit_protocol::UnreadCause::OutboxFull),
    };
    let resting = culprit_protocol::RestingPool {
        pool: "sales".into(),
        since: "2026-01-05T10:00:00Z".into(),
        databases: ["billing", "search"].map(str::to_owned),
    };
    let status = OutboxStatus::<()> {
        outbox_id: "outbox".into(),
        limits: OutboxLimits::default(),
        captures: 0,
        ready: 0,
        unarchived: 0,
        oldest_unarchived_ms: None,
        quarantine_rules: QuarantineCounts::default(),
        source_debts: 0,
        unconfirmed_sources: 0,
        unfinished: 0,
        connection_controls_pending: 0,
        charged_bytes: 0,
        dropped_context: Default::default(),
        failed_work: Vec::new(),
        unread: vec![unread],
        resting_pools: vec![resting],
        entries: Vec::new(),
        next_cursor: None,
    };
    let expected = [
        "Nothing has been read from orders for 2 h. The outbox is full, so the reads wait for room. A new incident \
         there would go unnoticed.",
        "The pool sales has rested since 2026-01-05T10:00:00Z, because billing and search gave no answer. After each rest \
         one of its databases is asked first, and the others follow when it answers.",
    ];
    assert_eq!(status_lines(&status, 2 * 3_600_000).collect::<Vec<_>>(), expected);
}
