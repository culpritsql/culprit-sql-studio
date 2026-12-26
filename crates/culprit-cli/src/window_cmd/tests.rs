use super::*;
use crate::{Cli, Command, arguments::parse_cursor};
use clap::Parser;
use culprit_protocol::PublishedResourceCursor;
#[test]
fn ordinary_archive_window_accepts_only_resource_time_and_config_and_makes_full_workload_explicit() {
    let parse = |extra: &[&str]| {
        let mut args = vec![
            "culprit",
            "window",
            "orders",
            "--from",
            "2020-01-01T06:00:00Z",
            "--until",
            "2020-01-01T08:00:00Z",
            "--config",
            "archive.json",
        ];
        args.extend(extra);
        Cli::try_parse_from(args)
    };
    let Command::Window(args) = parse(&[]).unwrap().command else { panic!() };
    assert_eq!(args.resource, "orders");
    assert!(!args.workload);
    assert!(args.cursor.is_none());
    let Command::Window(args) = parse(&["--workload"]).unwrap().command else { panic!() };
    assert!(args.workload);
    for extra in [&["--range", "manual-hash"][..], &["--connection", "production"][..], &["--password", "private"][..]]
    {
        assert!(parse(extra).is_err());
    }
    assert!(parse(&["--cursor", "{}", "--workload"]).is_err());
}
#[test]
fn copied_continuation_requires_fixed_cutoff_and_never_accepts_an_unvalidated_locator() {
    assert!(parse_cursor("{}").is_err());
    assert!(parse_cursor(&"x".repeat(4097)).is_err());
    let cursor = PublishedResourceCursor {
        selection_key: culprit_model::plan::digest(b"selection"),
        position: culprit_protocol::PublishedResourcePosition {
            resource_id: culprit_model::plan::digest(b"resource"),
            source_id: culprit_model::plan::digest(b"source"),
            range_id: culprit_model::plan::digest(b"range"),
        },
    };
    assert_eq!(parse_cursor(&serde_json::to_string(&cursor).unwrap()).unwrap(), cursor);
}

#[test]
fn human_window_preserves_unknown_coverage_qualified_roles_escaping_and_the_bound_continuation() {
    use culprit_core::*;
    use culprit_model::t;
    use culprit_protocol::{
        PublishedResourceCursor, PublishedResourcePosition, PublishedResourceSelector, PublishedResourceWindow,
        WarehouseWindowGap, WarehouseWindowQuery, WarehouseWindowView,
    };
    let incidents = crate::incident_cmd::tests::incident_report();
    let mut report = WarehouseWindowReport {
        request: WarehouseWindowQuery {
            resource: PublishedResourceSelector {
                namespace_id: culprit_model::plan::digest(b"namespace"),
                database: incidents.database.clone(),
            },
            window: PublishedResourceWindow { from: incidents.from.clone(), until: incidents.until.clone() },
            as_of: incidents.recorded_before.clone(),
            view: WarehouseWindowView::PublishedAnswers,
            page_rows: 1,
            after: None,
        },
        discovery_complete: false,
        originals: vec![],
        workload: WindowWorkload::NotRequested,
        next: Some(PublishedResourceCursor {
            selection_key: culprit_model::plan::digest(b"selection"),
            position: PublishedResourcePosition {
                resource_id: culprit_model::plan::digest(b"resource"),
                source_id: culprit_model::plan::digest(b"source"),
                range_id: culprit_model::plan::digest(b"range"),
            },
        }),
        archive_work: incidents.archive_work.clone(),
        answers: Default::default(),
        incidents,
        incident_limitations: vec![],
        published: vec![],
        gaps: vec![WarehouseWindowGap::MorePublishedAnalyses, WarehouseWindowGap::NoPublishedAnalyses],
        qualifications: vec![],
        telemetry: None,
    };
    culprit_core::prepare_window_report_for_reader(&mut report);
    let human = native::window(&report, &culprit_portable_roster::builtin_roster()).unwrap();
    for reason in [
        t!("window.reader.no_answers"),
        t!("window.reader.more"),
        t!("window.reader.workload_not_requested"),
        t!("view.case.status.candidates_only"),
    ] {
        assert!(human.contains(&reason), "{reason}");
    }
    assert!(!human.contains('\u{1b}'));
    assert!(human.contains("\\u{1b}"));
    assert!(human.contains("--as-of"));
    assert!(human.contains("--cursor"));
    assert!(
        !human.contains(report.incidents.incidents[0].revision_reference.manifest_sha256.as_str()),
        "private receipt is not human identity"
    );
}

#[test]
fn selected_window_text_words_only_qualified_jobs_and_original_read_bounds() {
    use culprit_core::{telemetry::*, *};
    use culprit_model::{engine_access::EngineAccess, t};
    use culprit_protocol::{
        PublishedResourceSelector, PublishedResourceWindow, WarehouseWindowQuery, WarehouseWindowView, WindowJobsPoint,
    };
    use culprit_workspace::fixture_admission::{cases::JobsCase, recorded::jobs_evidence};

    let (source, records) = jobs_evidence(JobsCase::Failed);
    let observed = source.observation.snapshot().unwrap();
    let rows = records
        .into_iter()
        .map(|record| {
            let TelemetryRecord::Operational(row) = record else { panic!("Timescale Jobs") };
            row
        })
        .collect();
    let read = facts::EngineFact::jobs_from_source(&source, rows, true).unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[read.engine()]).unwrap();
    let owner = roster.require(&read.engine()).unwrap();
    let jobs = analysis::jobs::explain(&read, EngineAccess::admitted(owner), &roster).unwrap();
    let section = analysis::jobs::retained_section(owner, &jobs).unwrap();
    let incidents = crate::incident_cmd::tests::incident_report();
    let report = WarehouseWindowReport {
        request: WarehouseWindowQuery {
            resource: PublishedResourceSelector {
                namespace_id: culprit_model::plan::digest(b"namespace"),
                database: incidents.database.clone(),
            },
            window: PublishedResourceWindow { from: incidents.from.clone(), until: incidents.until.clone() },
            as_of: incidents.recorded_before.clone(),
            view: WarehouseWindowView::CompatibleWorkload,
            page_rows: 1,
            after: None,
        },
        archive_work: incidents.archive_work.clone(),
        discovery_complete: true,
        incident_limitations: vec![],
        originals: vec![],
        workload: WindowWorkload::NotRequested,
        next: None,
        published: vec![],
        gaps: vec![],
        qualifications: vec![],
        telemetry: Some(WindowTelemetry {
            jobs: vec![WindowJobsPoint {
                original: incidents.incidents[0].revision_reference.capture_ref(),
                native_clock: source.observation.envelope().native_clock(),
                read_complete: true,
                section: culprit_model::presentation::section::public_jobs(&section),
            }],
            ..Default::default()
        }),
        answers: Default::default(),
        incidents,
    };
    let text = native::window(&report, &roster).unwrap();
    assert!(text.contains(&t!("view.jobs.title")));
    assert!(text.contains(&t!(
        "window.cli.native_section",
        from = &observed.observed_from,
        until = &observed.observed_until
    )));
    assert!(text.contains("53200"));
    assert!(!text.contains("current_configuration_check"));
    assert!(!text.contains("private-jobs-host.invalid"));
}

#[test]
fn artifact_details_require_explicit_whole_recovery_opt_in_and_no_native_route_or_manual_range() {
    let parse = |extra: &[&str]| {
        let mut args = vec![
            "culprit",
            "window",
            "orders",
            "--from",
            "2020-01-01T06:00:00Z",
            "--until",
            "2020-01-01T08:00:00Z",
            "--config",
            "archive.json",
        ];
        args.extend(extra);
        Cli::try_parse_from(args)
    };
    assert!(parse(&["--detail", "1"]).is_err());
    assert!(parse(&["--full-payloads"]).is_err());
    let Command::Window(args) = parse(&["--detail", "1", "--full-payloads"]).unwrap().command else { panic!() };
    assert_eq!(args.detail, Some(1));
    assert!(args.full_payloads);
    assert!(parse(&["--detail", "1", "--full-payloads", "--range", "manual"]).is_err());
}
