use super::*;
use crate::capture_fixtures::mssql_test_ext::MssqlAgentJobsSnapshot;
use crate::reports::fixtures::{ReportFixture, set_section};
use culprit_check_kit::presentation::section::BRIEF_ENTRY_LIMIT;
use culprit_core::Report;
use culprit_core::ResolvedSnapshot;
use culprit_model::presentation::section::public_jobs;
use culprit_model::{
    JobEntryRow, Metric,
    coverage::{SourceOutcome, SourceState},
    identity::DatabaseIdentity,
};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
};
use culprit_mssql::agent_jobs::{
    CONTEXT as MSSQL_AGENT_CONTEXT_SOURCE, HISTORY as MSSQL_AGENT_HISTORY_SOURCE, JOBS as MSSQL_AGENT_JOBS_SOURCE,
    MssqlAgentAccess, MssqlAgentAvailability, MssqlAgentCapability, MssqlAgentHistory, MssqlAgentJob,
    MssqlAgentJobsMetadata, MssqlAgentMetadataRecheck, MssqlAgentObject, MssqlAgentVisibility,
    STEPS as MSSQL_AGENT_STEPS_SOURCE,
};
use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
use culprit_postgres_knowledge::timescale::jobs::evidence::{
    TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleJobProcedure,
    TimescaleJobProcedureOrigin, TimescaleJobRun, TimescaleJobRunVisibility, TimescaleJobRunWindow, TimescaleJobState,
    TimescaleJobStatistics, TimescaleJobViewCapability, TimescaleJobViewKind, TimescaleJobViewState,
    TimescaleJobsMetadata, TimescaleJobsSnapshot, TimescaleReportedJobProcedure, TimescaleReportedJobState,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
const FROM: &str = "2026-11-15T12:00:00.123456Z";
const UNTIL: &str = "2026-11-15T12:00:01.123456Z";
fn resolved(report: &Report) -> ResolvedSnapshot<'_> {
    crate::fixture_admission::admit_snapshot(&report.snapshot)
}

fn publish(output: &mut Value, report: &Report) -> culprit_model::error::Result<()> {
    let admitted = crate::resolve_report(report, crate::fixture_admission::fixture_roster())?;
    ReportSections::retained(&admitted)?.write_json(output, true);
    Ok(())
}

fn metadata() -> TimescaleJobsMetadata {
    TimescaleJobsMetadata {
        extension: Some(NativeIdentity::new("17000").qualified("database_oid", "16384").qualified("version", "2.31.0")),
        views: [
            TimescaleJobViewKind::Jobs,
            TimescaleJobViewKind::Statistics,
            TimescaleJobViewKind::History,
            TimescaleJobViewKind::Errors,
            TimescaleJobViewKind::ContinuousAggregates,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| TimescaleJobViewCapability {
            kind,
            state: TimescaleJobViewState::Available,
            identity: Some(
                NativeIdentity::new((18000 + index).to_string())
                    .qualified("extension_oid", "17000")
                    .qualified("view", kind.native_name())
                    .qualified("columns", digest(kind.native_name().as_bytes())),
            ),
        })
        .collect(),
        run_view: Some(TimescaleJobViewKind::History),
        run_visibility: TimescaleJobRunVisibility::JobOwners,
        successful_runs_logged: Some(false),
        database_writable: Some(true),
        run_window: TimescaleJobRunWindow { from: "2026-11-14T12:00:00.123456Z".into(), until: FROM.into() },
    }
}
fn state(index: u32) -> culprit_core::Observation {
    let point = TimescaleJobState {
        position: index + 1,
        observed_at: FROM.to_owned(),
        job_id: (1000 + index).to_string(),
        procedure: TimescaleJobProcedure { schema: "public".into(), name: "private-job-procedure".into() },
        owner: "private-job-owner".into(),
        runs_shown: true,
        scheduled: true,
        schedule_interval: "1 mon".into(),
        max_runtime: "01:00:00".into(),
        max_retries: "-1".into(),
        retry_period: "00:05:00".into(),
        fixed_schedule: Some(true),
        configuration_check: Some(TimescaleJobProcedure {
            schema: "public".into(),
            name: "private-configuration-check".into(),
        }),
        initial_start: None,
        next_start: None,
        hypertable: None,
        statistics: Some(TimescaleJobStatistics {
            reported_job_state: Some(TimescaleReportedJobState::Running),
            last_run_status: None,
            last_run_started_at: None,
            last_successful_finish: None,
            last_run_finished_at: None,
            last_run_duration: None,
            next_start: None,
            total_runs: Some("9007199254740993".into()),
            total_successes: Some("0".into()),
            total_failures: None,
        }),
    };
    culprit_core::Observation::sample(
        TIMESCALE_JOBS_SOURCE,
        point.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobState(Box::new(point)),
        )),
    )
}
fn report() -> Box<Report> {
    let mut report: Box<Report> =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/pg-demo.report.json")))
            .unwrap();
    let database = DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "private-job-database",
        "private-job-host.invalid",
        5432,
        None,
    );
    assert_eq!(report.snapshot.server.engine, database.engine);
    report.snapshot.server.database = database.database.clone();
    report.snapshot.bind_identity(database.clone());
    let mut observations = (0..8).map(state).collect::<Vec<_>>();
    let run = TimescaleJobRun {
        position: 1,
        observed_at: UNTIL.to_owned(),
        native_run_id: Some("9007199254740994".into()),
        job_id: "1000".into(),
        procedure: Some(TimescaleReportedJobProcedure {
            label: TimescaleJobProcedure { schema: "public".into(), name: "private-job-reported-procedure".into() },
            origin: TimescaleJobProcedureOrigin::StoredOrCurrent,
        }),
        process_id: Some("2147483647".into()),
        started_at: "2026-11-15T11:00:00Z".into(),
        finished_at: Some("2026-11-15T11:01:00Z".into()),
        succeeded: Some(false),
        sql_state: Some("53200".into()),
    };
    observations.push(culprit_core::Observation::sample(
        TIMESCALE_JOB_RUNS_SOURCE,
        run.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobRun(Box::new(run)),
        )),
    ));
    let native = TimescaleJobsSnapshot {
        context: NativeReadContext {
            target: database.into(),
            partition: SourcePartition::InstanceLocal { member: None, epoch: Some("run-of-the-server".into()) },
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            database_writable: Some(true),
        },
        metadata: metadata(),
        sources: vec![
            StateSourceCoverage::collected(TIMESCALE_JOBS_SOURCE.into(), 8),
            StateSourceCoverage::observed(TIMESCALE_JOB_RUNS_SOURCE.into(), 1, false),
            StateSourceCoverage::observed(TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE.into(), 0, true),
        ],
        observations,
    };
    assert!(native.is_valid());
    report
        .snapshot
        .set_jobs_fact(Some(culprit_core::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobs {
                snapshot: Box::new(native),
                read_complete: true,
            },
        )))
        .unwrap();
    report
        .snapshot
        .sources
        .retain(|source| !matches!(source.source.as_str(), TIMESCALE_JOBS_SOURCE | TIMESCALE_JOB_RUNS_SOURCE));
    report.snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(TIMESCALE_JOBS_SOURCE).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    install_job_history(&mut report);
    report
}

fn install_job_history(report: &mut Report) {
    let snapshot = resolved(report);
    let history = culprit_core::analysis::jobs::explain_snapshot(
        snapshot.wire(),
        culprit_model::engine_access::EngineAccess::admitted(snapshot.engine()),
        snapshot.roster(),
    )
    .unwrap();
    set_section!(report, Shared::JobHistory, history.map(Box::new));
}
#[test]
fn jobs_recompute_raw_points_keep_full_counts_and_bound_presentation_without_physical_context() {
    let report = report();
    let mut output = json!({});
    publish(&mut output, &report).unwrap();
    assert_eq!(output["job_section"]["rows"].as_array().unwrap().len(), BRIEF_ENTRY_LIMIT);
    assert_eq!(output["job_rows"], json!({"available": 9, "presented": BRIEF_ENTRY_LIMIT}));
    assert_eq!(output["job_section"]["header"]["observed_rows"], 9);
    assert_eq!(output["job_section"]["header"]["status"], "partial");
    assert!(output["job_section"]["header"]["provenance"]["database"].is_null());
    let text = output.to_string();
    assert!(text.contains("9007199254740993"));
    assert!(text.contains(FROM));
    for private in [
        "private-job-database",
        "private-job-host",
        "private-job-owner",
        "private-job-procedure",
        "private-configuration-check",
        "private-job-reported-procedure",
        "2147483647",
    ] {
        assert!(!text.contains(private), "{private}");
    }
}
#[test]
fn a_shared_section_names_the_job_in_both_saved_arguments_and_rendered_words() {
    use culprit_model::message;

    let report = report();
    let snapshot = resolved(&report);
    let admitted = crate::resolve_report(&report, snapshot.roster()).unwrap();
    let mut output = json!({});
    let shared = crate::presentation::disclosure::report(&admitted).unwrap();
    publish(&mut output, &shared).unwrap();
    let rows: Vec<JobEntryRow> = serde_json::from_value(output["job_section"]["rows"].clone()).unwrap();
    let failed = rows.iter().find(|row| row.source.as_str() == TIMESCALE_JOB_RUNS_SOURCE).unwrap();
    let job = failed.job_id.as_deref().unwrap();
    assert_eq!(job, "1000");
    let expected = message!("view.jobs.run.failed_title", job = job);
    assert_eq!(failed.entry.title.source(), Some(&expected));
    assert_eq!(failed.entry.title.text(), expected.render());
    assert!(failed.entry.explanation.source().unwrap().matches_rendering(failed.entry.explanation.text()));

    let original = culprit_core::analysis::jobs::published_section(snapshot).unwrap().unwrap();
    let run = original.rows.iter().find(|row| row.source.as_str() == TIMESCALE_JOB_RUNS_SOURCE).unwrap();
    assert_eq!(run.entry.title.source(), Some(&message!("view.jobs.run.failed_title", job = "1000")));
}

#[test]
fn stale_or_missing_derived_reports_never_replace_the_original_native_jobs() {
    let mut report = report();
    let mut expected = json!({});
    publish(&mut expected, &report).unwrap();
    let mut stale = culprit_core::analysis::jobs::published_section(resolved(&report)).unwrap().unwrap();
    stale.header.provenance.taken_at = culprit_model::UtcInstant::parse(&report.snapshot.taken_at).unwrap();
    stale.rows[0].entry.explanation = culprit_model::LocalizedText::engine("STALE-PRIVATE-EXPLANATION");
    report.set_jobs(Some(Box::new(stale)));
    let mut stale = report.sections.job_history().unwrap().clone();
    let mut forged = stale.clone();
    forged.title = culprit_model::i18n::ReportText::display_only("STALE-PRIVATE-TITLE");
    assert!(
        culprit_core::SharedDetail::JobHistory(Box::new(forged))
            .bind(report.snapshot.section_origin().unwrap())
            .is_err()
    );
    stale.summary = culprit_model::i18n::ReportText::display_only("STALE-PRIVATE-SUMMARY STALE-PRIVATE-TITLE");
    stale.native_rows = 999;
    stale.entries[0].row.metrics.push(Metric::said_text("view.jobs.metric.total_runs", "STALE-PRIVATE-COUNT"));
    report.put_shared_fixture(culprit_core::SharedDetail::JobHistory(Box::new(stale)));
    let mut actual = json!({});
    publish(&mut actual, &report).unwrap();
    assert_eq!(actual, expected);
    set_section!(report, Shared::JobHistory, None);
    let mut actual = json!({});
    publish(&mut actual, &report).unwrap();
    assert_eq!(actual, expected);
}
#[test]
fn valid_foreign_carriers_are_refused_even_when_a_cached_report_claims_matching_jobs() {
    for changed in ["database", "engine", "endpoint", "incarnation"] {
        let mut report = report();
        match changed {
            "database" => report.snapshot.server.database = "different-database".into(),
            "engine" => report.snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL,
            "endpoint" => report.snapshot.bind_identity(DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
                "private-job-database",
                "different.invalid",
                5432,
                None,
            )),
            _ => {
                let culprit_core::facts::EngineFact::Postgres(
                    culprit_postgres_knowledge::facts::PostgresFact::TimescaleJobs { snapshot: native, .. },
                ) = report.snapshot.jobs_fact_mut().unwrap()
                else {
                    panic!()
                };
                let CollectionTarget::Database(database) = &mut native.context.target else { panic!() };
                database.incarnation = Some("captured-native-db".into());
                report.snapshot.identity.as_mut().unwrap().incarnation = Some("other-native-db".into());
            }
        }
        let identity = report.snapshot.identity.as_mut().unwrap();
        identity.engine = report.snapshot.server.engine.clone();
        identity.database.clone_from(&report.snapshot.server.database);
        report.rebind_section_provenance();
        let raw = report
            .snapshot
            .observations
            .iter()
            .find(|row| row.source == TIMESCALE_JOBS_SOURCE)
            .and_then(|row| row.body.engine_fact())
            .unwrap();
        assert!(raw.is_valid_jobs_read());
        if changed == "engine" {
            assert!(report.snapshot.jobs_fact().is_err());
        } else {
            assert_eq!(report.snapshot.jobs_fact().unwrap(), Some(raw));
        }
        assert!(report.sections.job_history().is_some(), "a stale cached view must not admit foreign facts");
        let mut output = json!({});
        let refusal = publish(&mut output, &report).unwrap_err();
        assert_eq!(refusal.code, culprit_model::error::ErrorCode::InvalidInput, "{changed}");
        assert!(output.get("job_section").is_none(), "{changed}");
    }
}
#[test]
fn unknown_outer_identity_retains_independent_native_points_with_the_shared_namespace_limit() {
    let mut report = report();
    report.snapshot.identity = None;
    report.rebind_section_provenance();
    let mut output = json!({});
    publish(&mut output, &report).unwrap();
    assert_eq!(output["job_section"]["header"]["observed_rows"], 9);
    assert!(
        output["job_section"]["header"]["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limit| limit["text"] == culprit_model::t!("view.observations.limit.namespace"))
    );
}
#[test]
fn source_only_failure_remains_explicit_and_a_stale_cached_view_cannot_resurrect_missing_raw_points() {
    let mut report = report();
    report.snapshot.set_jobs_fact(None).unwrap();
    report
        .snapshot
        .sources
        .retain(|source| !matches!(source.source.as_str(), TIMESCALE_JOBS_SOURCE | TIMESCALE_JOB_RUNS_SOURCE));
    report.snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(TIMESCALE_JOBS_SOURCE).expect("a valid source identifier"),
        state: SourceState::Unavailable,
        reason: Some(culprit_model::LocalizedText::engine("Native permission denied.")),
    });
    assert!(report.sections.job_history().is_some());
    let mut output = json!({});
    publish(&mut output, &report).unwrap();
    let section = &output["job_section"];
    assert_eq!(section["header"]["status"], "unavailable");
    assert_eq!(section["header"]["unavailable_reasons"][0]["message"]["text"], "Native permission denied.");
    assert!(section["header"]["observed_rows"].is_null());
    assert_eq!(section["rows"], json!([]));
}

#[test]
fn agent_projection_identifies_original_jobs_and_steps_without_borrowing_current_definitions() {
    let mut report: Box<Report> = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mssql-demo.report.json"
    )))
    .unwrap();
    report.snapshot.identity = None;
    report.rebind_section_provenance();
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("PRIVATE-AGENT-MACHINE"),
        native: NativeIdentity::new("PRIVATE-AGENT-SERVER"),
    };
    let job = MssqlAgentJob {
        observed_at: culprit_model::UtcInstant::parse(FROM).unwrap(),
        job_id: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb".into(),
        name: "current import configuration".into(),
        enabled: true,
        start_step_id: "1".into(),
        version_number: "2".into(),
        created_without_offset: None,
        modified_without_offset: None,
        activity: None,
    };
    let history = MssqlAgentHistory {
        observed_at: culprit_model::UtcInstant::parse(UNTIL).unwrap(),
        job_id: job.job_id.clone(),
        instance_id: "2147483647".into(),
        record_before: None,
        step_id: "1".into(),
        stored_step_name: Some("original failed import".into()),
        run_status: 0,
        run_date: "20261115".into(),
        run_time: "0".into(),
        run_duration: "250101".into(),
        sql_message_id: "0".into(),
        sql_severity: "0".into(),
        retries_attempted: "0".into(),
        reported_server: Some("PRIVATE-AGENT-HISTORY-SERVER".into()),
    };
    let job_id = job.job_id.clone();
    let other_history = MssqlAgentHistory {
        job_id: "cccccccc-1111-2222-3333-dddddddddddd".into(),
        instance_id: "2147483646".into(),
        stored_step_name: Some("original failed cleanup".into()),
        ..history.clone()
    };
    let other_job_id = other_history.job_id.clone();
    let rows = vec![
        culprit_core::Observation::sample(
            MSSQL_AGENT_JOBS_SOURCE,
            job.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlAgentJob(Box::new(job)),
            )),
        ),
        culprit_core::Observation::sample(
            MSSQL_AGENT_HISTORY_SOURCE,
            history.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlAgentHistory(Box::new(history)),
            )),
        ),
        culprit_core::Observation::sample(
            MSSQL_AGENT_HISTORY_SOURCE,
            other_history.key().unwrap(),
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlAgentHistory(Box::new(other_history)),
            )),
        ),
    ];
    let read = MssqlAgentJobsSnapshot {
        context: NativeReadContext {
            target: CollectionTarget::Shared(member.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(member),
                epoch: Some("PRIVATE-AGENT-EPOCH".into()),
            },
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            database_writable: None,
        },
        metadata: MssqlAgentJobsMetadata {
            engine_edition: 3,
            major_version: 16,
            availability: MssqlAgentAvailability::Supported,
            visibility: MssqlAgentVisibility::Sysadmin,
            history_limit: 256,
            recheck: MssqlAgentMetadataRecheck::Unchanged,
            capabilities: [
                MssqlAgentObject::Jobs,
                MssqlAgentObject::Steps,
                MssqlAgentObject::History,
                MssqlAgentObject::Activity,
                MssqlAgentObject::Sessions,
                MssqlAgentObject::Services,
            ]
            .into_iter()
            .enumerate()
            .map(|(i, object)| MssqlAgentCapability {
                object,
                access: MssqlAgentAccess::Available,
                columns_sha256: Some(digest(object.native_name().as_bytes())),
                object_id: Some((i + 100).to_string()),
            })
            .collect(),
        },
        sources: vec![
            StateSourceCoverage::collected(MSSQL_AGENT_JOBS_SOURCE.into(), 1),
            StateSourceCoverage::collected(MSSQL_AGENT_STEPS_SOURCE.into(), 0),
            StateSourceCoverage::observed(MSSQL_AGENT_HISTORY_SOURCE.into(), 2, false),
            StateSourceCoverage::unavailable(
                MSSQL_AGENT_CONTEXT_SOURCE.into(),
                culprit_model::error::ErrorCode::PermissionDenied,
                None,
            ),
        ],
        observations: rows,
    };
    assert!(read.is_valid_read(true));
    report
        .snapshot
        .set_jobs_fact(Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::AgentJobs {
            snapshot: Box::new(read),
            read_complete: true,
        })))
        .unwrap();
    install_job_history(&mut report);
    report.edit_fixture(
        |s| match s {
            culprit_core::ReportSection::Shared { detail: culprit_core::SharedDetail::JobHistory(value), .. } => {
                Some(value)
            }
            _ => None,
        },
        |detail| {
            detail.summary = culprit_model::i18n::ReportText::display_only("PRIVATE-AGENT-CACHED-PROSE");
        },
    );
    let mut output = json!({});
    publish(&mut output, &report).unwrap();
    assert_eq!(output["job_section"]["header"]["observed_rows"], 3);
    assert_eq!(output["job_section"]["header"]["status"], "partial");
    assert!(output.to_string().contains("250101"));
    assert!(!output.to_string().contains("PRIVATE-AGENT"));
    let entries = output["job_section"]["rows"].as_array().unwrap();
    let histories = entries.iter().filter(|entry| entry["source"] == MSSQL_AGENT_HISTORY_SOURCE).collect::<Vec<_>>();
    assert_eq!(histories.len(), 2);
    assert!(
        histories.iter().any(|entry| entry["job_id"] == job_id && entry.to_string().contains("original failed import"))
    );
    assert!(
        histories
            .iter()
            .any(|entry| entry["job_id"] == other_job_id && entry.to_string().contains("original failed cleanup"))
    );
    assert!(histories.iter().all(|entry| !entry.to_string().contains("current import configuration")));
    assert!(
        entries
            .iter()
            .any(|entry| entry["job_id"] == job_id && entry.to_string().contains("current import configuration"))
    );
    assert!(histories.iter().all(|row| row["occurred_at"].is_null()));
    assert!(histories.iter().all(|row| row["state"] == "failed"));
    assert!(histories.iter().all(|row| row.get("session_id").is_none()));
}

#[test]
fn agent_service_states_keep_their_native_labels_and_exclude_unselected_text() {
    let row = JobEntryRow {
        source: culprit_model::SourceId::parse(MSSQL_AGENT_CONTEXT_SOURCE).unwrap(),
        observation_key: "original-agent-context".into(),
        job_id: None,
        state: None,
        occurred_at: None,
        metrics: vec![
            Metric::said_text("view.mssql_agent_jobs.field.service_name", "SQL Server Agent (instance A)"),
            Metric::said_text("view.mssql_agent_jobs.field.service_status", "4"),
            Metric::said_text("view.mssql_agent_jobs.field.service_name", "SQL Server (instance A)"),
            Metric::said_text("view.mssql_agent_jobs.field.service_status", "1"),
            Metric::text("unselected command", "PRIVATE-COMMAND-CANARY").keyed("unselected-command"),
            Metric::said_text("view.mysql_events.field.name", "FOREIGN-SCHEDULER-CANARY"),
        ],
        entry: culprit_model::SectionEntry {
            title: culprit_model::LocalizedText::engine("Agent context"),
            explanation: culprit_model::LocalizedText::engine("Original service observations"),
            values: vec![],
            investigation: vec![culprit_model::LocalizedText::engine("Inspect the recorded service state.")],
            verification: vec![culprit_model::LocalizedText::engine("Compare a new bounded observation.")],
        },
    };
    let mut history = row.clone();
    history.source = culprit_model::SourceId::parse(MSSQL_AGENT_HISTORY_SOURCE).unwrap();
    let history = publish_row(culprit_portable_roster::engine_ids::MSSQL, history);
    assert_eq!(history["metrics"], json!([]));
    let output = publish_row(culprit_portable_roster::engine_ids::MSSQL, row);
    let metrics = output["metrics"].as_array().unwrap();
    assert_eq!(metrics.len(), 4);
    assert!(metrics[0].to_string().contains("SQL Server Agent (instance A)"));
    assert!(metrics[2].to_string().contains("SQL Server (instance A)"));
    assert!(!output.to_string().contains("PRIVATE-COMMAND-CANARY"));
    assert!(!output.to_string().contains("FOREIGN-SCHEDULER-CANARY"));
}

#[test]
fn mysql_event_compact_output_uses_exact_original_reference_without_runtime_or_private_body_inference() {
    let unknown = culprit_model::t!("view.mysql_events.unknown");
    for last_started in ["2026-11-19T13:00:00", unknown.as_str()] {
        let row = JobEntryRow {
            source: culprit_model::SourceId::parse(MYSQL_SCHEDULED_EVENTS_SOURCE).unwrap(),
            observation_key: "original-event-catalog-key".into(),
            job_id: None,
            state: None,
            occurred_at: None,
            metrics: vec![
                Metric::said_text("view.mysql_events.field.name", "nightly_event"),
                Metric::said_text("view.mysql_events.field.schema", "shop"),
                Metric::said_text("view.mysql_events.field.last_started", last_started),
                Metric::said_text("view.mysql_events.field.time_zone", "SYSTEM"),
                Metric::text("unselected definition", "PRIVATE-EVENT-BODY-CANARY").keyed("unselected-event-definition"),
                Metric::text("unselected definer", "PRIVATE-DEFINER-CANARY").keyed("unselected-event-definer"),
            ],
            entry: culprit_model::SectionEntry {
                title: culprit_model::message!("view.mysql_events.event.title").into(),
                explanation: culprit_model::message!("view.mysql_events.event.unknown").into(),
                values: vec![],
                investigation: vec![culprit_model::message!("view.mysql_events.investigate").into()],
                verification: vec![culprit_model::message!("view.mysql_events.verify").into()],
            },
        };
        let observation_key = row.observation_key.clone();
        let output = publish_row(culprit_portable_roster::engine_ids::MYSQL, row);
        assert!(output["job_id"].is_null());
        assert_eq!(output["source"], MYSQL_SCHEDULED_EVENTS_SOURCE);
        assert_eq!(output["observation_key"], observation_key);
        let metrics = output["metrics"].as_array().unwrap();
        assert_eq!(metrics.len(), 4);
        assert_eq!(metrics[2]["key"], "view.mysql_events.field.last_started");
        assert_eq!(metrics[2]["text"], last_started);
        assert_eq!(metrics[3]["text"], "SYSTEM");
        let text = output.to_string();
        for forbidden in [
            "PRIVATE-EVENT-BODY-CANARY",
            "PRIVATE-DEFINER-CANARY",
            "EVENT_DEFINITION",
            "DEFINER",
            "query_id",
            "native_payload_sha256",
        ] {
            assert!(!text.contains(forbidden));
        }
        for unavailable in ["succeeded", "duration_ms", "current_worker"] {
            assert!(output.get(unavailable).is_none());
        }
        assert!(text.len() <= 4096);
    }
}

fn publish_row(engine: culprit_model::EngineId, row: JobEntryRow) -> Value {
    // Use the producer's declaration without a client-side copy of its field policy.
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&engine).unwrap();
    let declaration = culprit_core::own_policies(&owner.id()).jobs.unwrap();
    let origin = culprit_model::SectionProvenance {
        engine,
        scan_id: None,
        database: None,
        taken_at: culprit_model::UtcInstant::parse(UNTIL).unwrap(),
    };
    let outcome = SourceOutcome { source: row.source.clone(), state: SourceState::Collected, reason: None };
    let content = culprit_check_kit::sections::JobsContent {
        title: row.entry.title.clone(),
        observed_rows: 1,
        limitations: vec![],
        rows: vec![row],
    };
    let section = declaration.project(origin, &[outcome], Some(content)).unwrap().unwrap();
    json!(public_jobs(&section).rows[0])
}
