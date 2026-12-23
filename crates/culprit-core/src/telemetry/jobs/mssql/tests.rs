use super::MssqlAgentJobsSnapshot;
use crate::SnapshotDraft as Snapshot;
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::{
    CollectionDescription, DiagnosticOriginalCondition, ExportedRecord, SnapshotDataset, SourceObservation,
    StateSnapshotDescription, TelemetryRecord,
};
use culprit_model::plan::digest;
use culprit_model::{
    CaptureIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{coverage::SourceState, error::ErrorCode};
use culprit_mssql::agent_jobs::incidents::failed_agent_run_steps;
use culprit_mssql::agent_jobs::{
    CONTEXT as MSSQL_AGENT_CONTEXT_SOURCE, HISTORY as MSSQL_AGENT_HISTORY_SOURCE, JOBS as MSSQL_AGENT_JOBS_SOURCE,
    STEPS as MSSQL_AGENT_STEPS_SOURCE,
};
use culprit_mssql::agent_jobs::{
    MssqlAgentAccess, MssqlAgentAvailability, MssqlAgentCapability, MssqlAgentHistory, MssqlAgentJob,
    MssqlAgentJobsMetadata, MssqlAgentMetadataRecheck, MssqlAgentObject, MssqlAgentVisibility,
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};
fn read() -> MssqlAgentJobsSnapshot {
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("PRIVATE-agent-machine"),
        native: NativeIdentity::new("PRIVATE-agent-instance"),
    };
    let facts = [
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJob(
            Box::new(MssqlAgentJob {
                observed_at: culprit_model::UtcInstant::parse(FROM).unwrap(),
                job_id: JOB.into(),
                name: "PRIVATE-current-job-name".into(),
                enabled: true,
                start_step_id: "1".into(),
                version_number: "77".into(),
                created_without_offset: Some("2020-01-01T12:00:00.123".into()),
                modified_without_offset: None,
                activity: None,
            }),
        ))),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentHistory(
            Box::new(MssqlAgentHistory {
                observed_at: culprit_model::UtcInstant::parse(UNTIL).unwrap(),
                job_id: JOB.into(),
                instance_id: "2147483647".into(),
                step_id: "1".into(),
                stored_step_name: Some("PRIVATE-original-stored-label".into()),
                run_status: 0,
                run_date: "20200101".into(),
                run_time: "0".into(),
                run_duration: "250101".into(),
                sql_message_id: "0".into(),
                sql_severity: "0".into(),
                retries_attempted: "0".into(),
                reported_server: Some("PRIVATE-historical-server".into()),
            }),
        ))),
    ];
    MssqlAgentJobsSnapshot {
        context: NativeReadContext {
            target: CollectionTarget::Shared(member.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(member),
                epoch: Some("native-process-generation".into()),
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
            .map(|(index, object)| MssqlAgentCapability {
                object,
                access: MssqlAgentAccess::Available,
                columns_sha256: Some(digest(object.native_name().as_bytes())),
                object_id: Some((100 + index).to_string()),
            })
            .collect(),
            history_limit: 256,
            recheck: MssqlAgentMetadataRecheck::Unchanged,
        },
        sources: vec![
            StateSourceCoverage::collected(MSSQL_AGENT_JOBS_SOURCE.into(), 1),
            StateSourceCoverage::collected(MSSQL_AGENT_STEPS_SOURCE.into(), 0),
            StateSourceCoverage::observed(MSSQL_AGENT_HISTORY_SOURCE.into(), 1, false),
            StateSourceCoverage::unavailable(MSSQL_AGENT_CONTEXT_SOURCE.into(), ErrorCode::PermissionDenied, None),
        ],
        observations: facts
            .into_iter()
            .enumerate()
            .map(|(index, fact)| {
                let key = match &fact {
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlAgentJob(point),
                    )) => point.key().unwrap(),
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlAgentHistory(point),
                    )) => point.key().unwrap(),
                    _ => panic!("the fixture contains only Agent jobs and retained history"),
                };
                crate::Observation::sample(
                    if index == 0 { MSSQL_AGENT_JOBS_SOURCE } else { MSSQL_AGENT_HISTORY_SOURCE },
                    key,
                    fact,
                )
            })
            .collect(),
    }
}
const FROM: &str = "2020-01-01T12:00:00.000000001Z";
const UNTIL: &str = "2020-01-01T12:00:01.000000009Z";
const JOB: &str = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
fn description(read: &MssqlAgentJobsSnapshot) -> CollectionDescription {
    CollectionDescription {
        target: read.context.target.clone(),
        partition: read.context.partition.clone(),
        source: MSSQL_AGENT_JOBS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Jobs,
                observed_from: FROM.into(),
                observed_until: UNTIL.into(),
                records: read.sources.iter().map(|source| source.records).sum(),
                sources: read.sources.clone(),
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope {
                metadata: Box::new(read.metadata.clone()),
            }),
        ),
    }
}
#[test]
fn canonical_native_groups_keep_local_tokens_nullable_values_and_original_counts_without_current_definition_binding() {
    let roster = culprit_portable_roster::builtin_roster();
    let read = read();
    assert!(read.is_valid_read(true));
    let source = description(&read);
    let capture = CaptureIdentity { observation_id: "agent-core-capture".into(), revision: None };
    for row in &read.observations {
        let exported = ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        assert_eq!(exported.record, TelemetryRecord::Operational(row.clone()));
    }
    let EngineFact::Mssql(MssqlFact::AgentJobs { snapshot, read_complete: true }) =
        EngineFact::jobs_from_source(&source, read.observations.clone(), true).unwrap()
    else {
        panic!("complete Agent inventory")
    };
    let restored = *snapshot;
    assert!(restored.is_valid_read(true));
    assert_eq!(restored.context, read.context);
    assert_eq!(restored.sources, read.sources);
    assert_eq!(
        serde_json::from_slice::<MssqlAgentJobsSnapshot>(&serde_json::to_vec(&restored).unwrap()).unwrap(),
        restored
    );
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentHistory(
        point,
    ))) = &restored.observations[1].body
    else {
        panic!()
    };
    assert_eq!(point.run_time, "0");
    assert_eq!(point.run_duration, "250101");
    assert_eq!(point.stored_step_name.as_deref(), Some("PRIVATE-original-stored-label"));
}
#[test]
fn native_scope_profile_membership_duplicates_and_every_body_row_are_checked_before_presentation() {
    for change in [
        "member",
        "namespace",
        "engine",
        "epoch",
        "writable",
        "source",
        "duplicate",
        "guid",
        "clock",
        "overflow",
        "undeclared",
        "history-complete",
    ] {
        let mut changed = read();
        match change {
            "member" => {
                if let SourcePartition::InstanceLocal { member, .. } = &mut changed.context.partition {
                    *member = None;
                }
            }
            "namespace" => {
                changed.context.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MSSQL,
                    "app",
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into()
            }
            "engine" => {
                if let CollectionTarget::Shared(target) = &mut changed.context.target {
                    target.engine = culprit_portable_roster::engine_ids::POSTGRES;
                }
            }
            "epoch" => {
                if let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.context.partition {
                    *epoch = None;
                }
            }
            "writable" => changed.context.database_writable = Some(true),
            "source" => changed.observations[0].source = MSSQL_AGENT_HISTORY_SOURCE.into(),
            "duplicate" => {
                changed.observations.push(changed.observations[1].clone());
                changed.sources[2].records += 1;
            }
            "history-complete" => {
                changed.sources[2] = StateSourceCoverage::collected(MSSQL_AGENT_HISTORY_SOURCE.into(), 1)
            }
            "undeclared" => changed.sources[0].source = "unreported-native-source".into(),
            _ => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlAgentHistory(point),
                )) = &mut changed.observations[1].body
                else {
                    panic!()
                };
                match change {
                    "guid" => point.job_id = JOB.to_uppercase(),
                    "clock" => point.observed_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap(),
                    _ => point.instance_id = "2147483648".into(),
                };
            }
        }
        assert!(!changed.is_valid_read(false), "{change}");
    }
}
#[test]
fn incomplete_archive_bodies_preserve_original_source_population_and_never_become_complete_or_healthy_empty() {
    let original = read();
    let source = description(&original);
    assert!(EngineFact::jobs_from_source(&source, vec![], true).is_err());
    let EngineFact::Mssql(MssqlFact::AgentJobs { snapshot: read, read_complete: false }) =
        EngineFact::jobs_from_source(&source, vec![], false).unwrap()
    else {
        panic!("partial Agent inventory")
    };
    assert!(!read.is_valid_read(true));
    assert!(read.is_valid_read(false));
    assert_eq!(read.sources, original.sources);
    assert!(read.observations.is_empty());
    let mut changed = original.clone();
    changed.metadata.visibility = MssqlAgentVisibility::ExplicitSelect;
    assert!(!changed.is_valid_read(true), "owner-limited data cannot claim whole-instance completeness");
    for coverage in &mut changed.sources {
        if coverage.state == SourceState::Collected || coverage.state == SourceState::Empty {
            *coverage = StateSourceCoverage::observed(coverage.source.clone(), coverage.records, false);
        }
    }
    assert!(changed.is_valid_read(true));
}
#[test]
fn sharing_withholds_immutable_agent_identities_and_retains_one_repeatable_explicit_gap() {
    let roster = culprit_portable_roster::builtin_roster();
    let read = read();
    let before = read.clone();
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    crate::facts::mssql::set_agent_jobs(&mut snapshot, Some((Box::new(read), true))).unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert!(crate::facts::mssql::agent_jobs(&shared).is_none());
    let marker = shared.sources.iter().find(|source| source.source == MSSQL_AGENT_JOBS_SOURCE).unwrap();
    assert_eq!(marker.state, SourceState::Unavailable);
    assert_eq!(
        marker.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
        Some(culprit_model::message!("view.mssql_agent_jobs.sharing_withheld"))
    );
    assert!(!serde_json::to_string(&shared).unwrap().contains("PRIVATE-"));
    let repeated = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap();
    assert_eq!(repeated.sources.iter().find(|source| source.source == MSSQL_AGENT_JOBS_SOURCE), Some(marker));
    let (original, _) = crate::facts::mssql::agent_jobs(&snapshot).unwrap();
    assert_eq!(original, &before);
}

#[test]
fn only_a_failed_job_summary_opens_an_agent_incident() {
    let read = read();
    let source = description(&read);
    let original = read.observations.last().unwrap();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentHistory(
        run,
    ))) = &original.body
    else {
        panic!()
    };
    for (step, status, expected) in [("1", 0, false), ("0", 0, true), ("0", 1, false), ("0", 2, false), ("0", 4, false)]
    {
        let mut run = run.clone();
        run.step_id = step.into();
        run.run_status = status;
        let row = TelemetryRecord::Operational(crate::Observation::sample(
            MSSQL_AGENT_HISTORY_SOURCE,
            run.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlAgentHistory(run),
            )),
        ));
        assert_eq!(
            DiagnosticOriginalCondition::from_record(&source, &row).is_some(),
            expected,
            "step {step} status {status}"
        );
    }
}

#[test]
fn failed_steps_require_an_unbroken_history_and_the_recorded_run_window_on_one_server() {
    let read = read();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentHistory(
        history,
    ))) = &read.observations[1].body
    else {
        panic!()
    };
    let mut step = history.as_ref().clone();
    step.instance_id = "12".into();
    step.run_time = "235957".into();
    step.run_duration = "4".into();
    let mut summary = step.clone();
    summary.step_id = "0".into();
    summary.instance_id = "14".into();
    summary.run_time = "235955".into();
    summary.run_duration = "8".into();
    let mut concurrent = step.clone();
    concurrent.job_id = "56644321-0000-4000-8000-000000000001".into();
    concurrent.instance_id = "13".into();
    let pairs = |step: &MssqlAgentHistory, other: &MssqlAgentHistory, summary: &MssqlAgentHistory| {
        failed_agent_run_steps([(2, summary), (0, step), (1, other)])
            .into_iter()
            .map(|(summary, failed)| {
                assert!(std::ptr::eq(failed.history, step));
                (summary, failed.position)
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(pairs(&step, &concurrent, &summary), [(2, 0)]);
    assert!(failed_agent_run_steps([(2, &summary), (0, &step)]).is_empty());
    for change in
        ["foreign server", "unknown server", "after run", "before run", "retry", "later success", "duplicate row"]
    {
        let mut altered = step.clone();
        let mut middle = concurrent.clone();
        match change {
            "foreign server" => altered.reported_server = Some("another server".into()),
            "unknown server" => altered.reported_server = None,
            "after run" => altered.run_duration = "12".into(),
            "before run" => altered.run_time = "235950".into(),
            "retry" => altered.run_status = 2,
            "later success" => {
                middle.job_id = step.job_id.clone();
                middle.run_status = 1;
            }
            "duplicate row" => middle.instance_id = step.instance_id.clone(),
            _ => unreachable!(),
        }
        assert!(pairs(&altered, &middle, &summary).is_empty(), "{change}");
    }
}

#[test]
fn the_recorded_scope_makes_the_capture_a_jobs_read() {
    let read = read();
    crate::telemetry::jobs::tests::assert_jobs_capture(&description(&read));
    let context = read.context.clone();
    let fact = EngineFact::Mssql(MssqlFact::AgentJobs { snapshot: Box::new(read), read_complete: true });
    assert_eq!(fact.jobs_context(), Some(&context));
}
