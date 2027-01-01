//! Real physical recovery, normal default enrollment, selected source and canonical Gold publication.

use culprit_core::telemetry::{ActivityRequestFocus, RequestFocusPolicy};
use culprit_postgres_knowledge::secondary_recovery::{
    PostgresRecoveryConflictKind, PostgresRecoveryEndpoint, RecoveryConflictChange,
};

use super::*;
use crate::checks_synthesis::case_reading::{Claimed, TakingPart};
use culprit_model::{
    derived_diagnosis::DerivedParticipantRole as Role,
    error_detail::CollectionStop,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    native_counters::NativeCounterSet,
    replication::NativeReplicationSample,
};
use culprit_postgres_provider::native_test_support::ReadableSecondaryFixture;
use culprit_protocol::secondary_recovery::{RecoveryReaderEvidence, RecoveryReaderRole, SecondaryRecoveryPoint};
use culprit_protocol::{
    CollectionStatus, CollectionSubject, FleetCollectionEvent, OutboxLimits, SourceShutdown, TelemetryStream,
};

/// PostgreSQL's two reads of a replica, as the host saves them.
type ReplicaPoint =
    SecondaryRecoveryPoint<ActivityRequestFocus, PostgresRecoveryEndpoint<NativeCounterSet, NativeReplicationSample>>;

const QUESTION: SourceReadQuestion = SourceReadQuestion::ReadableSecondaryRecovery;
const ACTIVITY: &str = "postgres.activity";
/// The release that gets the whole case. The short test runs on others as well.
const MEASURED: i32 = 18;
/// The operator of this server wants to know about a long request after two seconds, so the test needn't wait for five
/// minutes. The server's clock counts them, and nobody can move that one on.
const LONG_AFTER_MS: u32 = 2_000;

/// One poll can't know whether a request works in rounds. The first one that sees the reader for long enough after another
/// poll opens the incident.
fn polls_until_the_incident() -> usize {
    let period_ms = 1000 * default_period(ACTIVITY);
    1 + LONG_AFTER_MS.div_ceil(period_ms) as usize
}

#[tokio::test]
#[ignore = "requires the explicit ownedPG18 physical pair and private receipt directory"]
async fn real_physical_standby_reader_conflict_uses_normal_controller_and_gold_without_inventing_cancelled_sql() {
    Box::pin(ReadableSecondaryFixture::run("readable-secondary", MEASURED, |fixture| Box::pin(prove(fixture)))).await;
}
#[tokio::test]
#[ignore = "requires the explicit owned physical pair; short actual endpoint check without an adverse wait"]
async fn real_physical_standby_endpoint_decodes_actual_union_columns_before_adverse_waits() {
    let release = std::env::var("CULPRIT_PG_RECOVERY_RELEASE").unwrap().parse().unwrap();
    Box::pin(ReadableSecondaryFixture::run("readable-secondary-endpoint", release, |fixture| {
        Box::pin(prove_endpoint(fixture))
    }))
    .await;
}
async fn prove_endpoint(fixture: &mut ReadableSecondaryFixture) {
    Box::pin(fixture.prepare()).await;
    fixture.establish_database_statistics_epoch().await;
    let directory = owned::automatic_directory("readable-secondary-endpoint").unwrap();
    let (config, workspace, plan) =
        configured_spec(&fixture.specification, "CULPRIT_PG_REPLICATION_PASSWORD", &directory);
    let inventory = plan.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&directory.join("fleet"), inventory, &config.shard).await.unwrap();
    let mut outbox = Box::new(
        Outbox::create(crate::capture_fixture_roster(), &directory.join("outbox"), OutboxLimits::default()).unwrap(),
    );
    let backend = plan.backend(&workspace);
    let mut events = Vec::new();
    {
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        Box::pin(step(&mut runner, &fixture.cancellation, &mut events)).await;
    }
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].schedule, "postgres.activity");
    let capture = events[0].capture.as_ref().unwrap();
    let baseline =
        Box::new(outbox.diagnostic_input(&capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap());
    let original = baseline
        .rows
        .iter()
        .find(|row| {
            matches!(
                &row.row.record, TelemetryRecord::Activity(actor) if actor.key.session == fixture.reader_identity
            )
        })
        .unwrap();
    let TelemetryRecord::Activity(actor) = &original.row.record else { panic!() };
    let snapshot = baseline.source.observation.activity().unwrap();
    let focus = ActivityRequestFocus {
        parent: original.reference.clone(),
        target: baseline.source.target.clone(),
        partition: baseline.source.partition.clone(),
        database_writable: snapshot.database_writable,
        source: baseline.source.source.clone(),
        epoch: snapshot.epoch.clone(),
        original_observed_at: snapshot.at.clone(),
        statement_identity: actor.statement_identity.clone(),
        original: actor.as_ref().clone(),
    };
    assert!(focus.is_readable_secondary_recovery_focus());
    let (point, metrics, queries) = Box::pin(fixture.recovery_endpoint(focus.request_origin())).await;
    let metrics = ReadWorkMetrics::from(metrics);
    assert!(point.is_valid());
    assert_eq!(point.native_epoch().as_deref(), focus.epoch.as_deref());
    assert_eq!(point.conflicts.identity.id, "pg_stat_database_conflicts");
    assert_eq!(point.replay.measurements.identity.id, "pg_recovery");
    assert_eq!(queries, 6, "the same endpoint decoder pays setup, both native bounds and one endpoint");
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    let cancellation_attempts = Box::pin(fixture.cancel_reader()).await;
    assert_eq!(cancellation_attempts, 1);
    // This direct source smoke is not an adverse incident, a controller answer or a conflict delta.
    owned::write_automatic_receipt(
        "readable-secondary-endpoint",
        "native-endpoint-columns.json",
        &serde_json::json!({
            "baseline_capture":capture,"original":focus.parent,"endpoint":point,
            "metrics":metrics,"source_queries_including_setup":queries,
            "adverse_wait_exercised":false,"controller_followup_exercised":false,
            "fixture_reader_cancellation_attempts":cancellation_attempts,"original_cancellation_join_and_rollback_confirmed":true,
            "native_cpu":null,"native_cost_measured":false,
        }),
    )
    .unwrap();
}
async fn prove(fixture: &mut ReadableSecondaryFixture) {
    let (timeout, cancelled) = Box::pin(fixture.verify_native_reader_retirement()).await;
    let (timeout, cancelled): (ReadWorkMetrics, ReadWorkMetrics) = (timeout.into(), cancelled.into());
    assert!(timeout.is_valid() && cancelled.is_valid());
    Box::pin(fixture.prepare()).await;
    fixture.establish_database_statistics_epoch().await;
    Box::pin(fixture.wait_until_the_reader_ran_for(LONG_AFTER_MS)).await;
    let directory = owned::automatic_directory("readable-secondary").unwrap();
    let (config, workspace, mut plan) =
        configured_spec(&fixture.specification, "CULPRIT_PG_REPLICATION_PASSWORD", &directory);
    let schedules = &mut plan.inventory.as_mut().unwrap().targets[0].schedules;
    let activity = schedules.iter_mut().find(|schedule| schedule.id == ACTIVITY).unwrap();
    let ScheduledCollection::Activity { policy } = &mut activity.collection else { panic!("polls") };
    policy.running_after_ms = Some(LONG_AFTER_MS);
    let inventory = plan.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&directory.join("fleet"), inventory, &config.shard).await.unwrap();
    let outbox_path = directory.join("outbox");
    let mut outbox =
        Box::new(Outbox::create(crate::capture_fixture_roster(), &outbox_path, OutboxLimits::default()).unwrap());
    let synthesis =
        Box::new(synthesis::NativeSynthesis::install(&mut outbox, &workspace, &fixture.cancellation).await.unwrap());
    let backend = plan.backend(&workspace);
    let mut events = Vec::new();
    let polls = polls_until_the_incident();
    // The polls, the settings, the statement counters and the question.
    let most = polls + BASELINES.len();
    {
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        Box::pin(step_within(most, &mut runner, &fixture.cancellation, &mut events)).await;
        assert_eq!(events[0].schedule, ACTIVITY);
    }
    let oracle;
    {
        // The existing journal restores the completed job and the resource cooldown. Keep the same Outbox, native
        // ownership and journal; this is not a new enrollment or an admission-clock reset. A poll that came too early
        // would leave the reader without an incident, and the question below wouldn't come.
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        while events.iter().filter(|event| event.schedule == ACTIVITY).count() < polls {
            Box::pin(step_within(most, &mut runner, &fixture.cancellation, &mut events)).await;
            if events.last().unwrap().schedule != ACTIVITY {
                only_baselines_may_come_between(&events);
            }
        }
        // Start the genuine replay conflict immediately after the adverse original. The standby cancels the reader after its delay.
        Box::pin(fixture.begin_replay_conflict()).await;
        Box::pin(step_within(most, &mut runner, &fixture.cancellation, &mut events)).await;
        assert_eq!(events.last().unwrap().schedule, "postgres.readable-secondary-recovery");
        // Observe the same live relation edge before the server's conflict cancellation boundary. This is the existing
        // single oracle read, not a synthetic edge or retry.
        oracle = Box::pin(fixture.relation_edge_observed()).await;
    }
    let mut others: Vec<_> = events[..events.len() - 1]
        .iter()
        .map(|event| event.schedule.as_str())
        .filter(|name| *name != ACTIVITY)
        .collect();
    others.sort_unstable();
    assert_eq!(
        others,
        BASELINES.iter().filter(|name| **name != ACTIVITY).copied().collect::<Vec<_>>(),
        "each of them runs once between the polls"
    );
    let baseline_capture =
        events.iter().rfind(|event| event.schedule == ACTIVITY).unwrap().capture.as_ref().unwrap().clone();
    let focused_capture = events.last().unwrap().capture.as_ref().unwrap().clone();
    let baseline = Box::new(
        outbox.diagnostic_input(&baseline_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
    );
    let selected = Box::new(
        outbox.diagnostic_input(&focused_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
    );
    let original=baseline.rows.iter().find(|row| matches!(&row.row.record,TelemetryRecord::Activity(actor) if actor.key.session == fixture.reader_identity)).unwrap();
    let TelemetryRecord::Activity(victim) = &original.row.record else { panic!() };
    assert!(victim.elapsed_ms.unwrap().get() >= u64::from(LONG_AFTER_MS));
    let (observation, point) = selected
        .rows
        .iter()
        .find_map(|row| match &row.row.record {
            TelemetryRecord::Operational(
                observation @ culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::ReadableSecondaryRecovery(point),
                        )),
                    ..
                },
            ) => Some((observation, point.as_ref())),
            _ => None,
        })
        .unwrap();
    assert_eq!(point.focus.parent, original.reference);
    assert_eq!(point.focus.original.key, victim.key);
    assert_eq!(point.context.database_writable, Some(false));
    assert!(point.context.has_qualified_local_owner());
    assert!(point.context.target.database().unwrap().incarnation.is_none());
    assert_eq!(point.binding, FocusedRequestBinding::Matched);
    assert_eq!(point.membership, FocusedRequestMembership::Observed);
    assert_eq!(point.request_end, BlockingRequestState::SameStatement);
    let snapshot = selected.source.observation.snapshot().unwrap();
    assert_eq!(snapshot.coverage_state().unwrap(), culprit_model::coverage::SourceState::Partial);
    let readers = point.native_blocking_readers();

    if oracle {
        assert_eq!(readers.len(), 1, "a real generation-qualified relation edge must survive the production decoder");
    }
    for reader in &readers {
        assert!(oracle);
        assert_eq!(reader.session, fixture.reader_identity);
    }
    let manifest = Box::new(outbox.verify(&focused_capture.observation_id).await.unwrap());
    let intent = manifest.investigation.as_ref().unwrap().intent_for_source(&selected.source).unwrap();
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else { panic!() };
    assert_eq!(focus.question, QUESTION);
    assert!(matches!(&intent.qualification, RecipeExecutionAdmission::BuiltinSafety { .. }));
    assert!(intent.qualification.cost_evidence().is_none());
    assert_eq!(intent.qualification.budget().max_queries, 9);
    assert_eq!(manifest.source_queries, 9);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead {
            focus: focus.clone(),
            execution: Box::new(SourceReadExecutionScope::from_context(QUESTION, &point.context).unwrap()),
        },
        budget: intent.qualification.budget().clone(),
    };
    // Qualify the strict8-query LIVE branch while the same reader still holds its original statement.
    // An ended branch legitimately needs less native work and cannot prove live-path budget refusal.
    let short_caller = Box::pin(short_caller_source(fixture, &request)).await;
    let mut normal_source_queries = 0_u32;
    for event in &events {
        let value = outbox.verify(&event.capture.as_ref().unwrap().observation_id).await.unwrap();
        assert_eq!(value.request.budget.max_queries, most_queries(&event.schedule), "{}", event.schedule);
        normal_source_queries = normal_source_queries.checked_add(value.source_queries).unwrap();
        assert_eq!(value.status, CollectionStatus::Complete);
        let metrics = value.read_metrics.as_ref().unwrap();
        assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
        assert_eq!((metrics.active_tasks, metrics.untracked_tasks), (0, 0));
        assert_eq!(metrics.templates.iter().map(|row| row.completed_tasks).sum::<u32>(), value.source_queries);
        assert!(value.source_queries <= value.request.budget.max_queries);
    }
    let mut archive = archive::NativeArchive::create(&directory, &fixture.cancellation).await.unwrap();
    let mut revisions = Vec::new();
    for entry in archive::retained(&outbox, &fixture.cancellation).await.unwrap() {
        revisions.extend(Box::pin(archive.capture(&outbox, &entry, &fixture.cancellation)).await.unwrap().revisions);
    }
    let history = Box::new(history::for_episode(&revisions, &intent.episode_id, &original.reference).unwrap());
    let stage = history.latest.source_reads.get(QUESTION).unwrap();
    let SourceReadStageState::Answered { answer } = &stage.state else {
        panic!("actual controller must retain its independent typed answer")
    };
    assert_eq!(answer.result().capture, focused_capture);
    assert_eq!(history.latest.first, original.reference);
    let stored = Box::pin(synthesis.drain(&mut outbox, &mut archive, &fixture.cancellation)).await.unwrap();
    let incident =
        stored.iter().find(|incident| incident.revision_reference == *history.references.last().unwrap()).unwrap();
    let culprit_core::telemetry::SourceReadAnswer::ReadableSecondaryRecovery(answer) = answer.as_ref() else {
        panic!("the captured point must answer the recovery investigation")
    };
    let report = culprit_core::analysis::readable_secondary_recovery::explain(answer, Some(observation)).unwrap();
    assert_eq!(report.readers.len(), readers.len());
    for (published, native) in report.readers.iter().zip(&readers) {
        assert_eq!(published.session, native.session);
        assert_eq!(published.observed_from, native.observed_from);
        assert_eq!(published.observed_until, native.observed_until);
        assert_eq!(published.role, RecoveryReaderRole::GrantedRelationHolder);
    }
    verify_gold(incident, victim, &report.readers);
    // The source's own adjacent endpoints stay honest even when this capture happens to observe zero.
    let (Some(before), Some(_)) = (point.before.as_deref(), point.after.as_deref()) else { panic!() };
    Box::pin(fixture.await_native_conflict()).await;
    let (after, endpoint_metrics, endpoint_queries) =
        Box::pin(fixture.recovery_endpoint(point.focus.request_origin())).await;
    let endpoint_metrics = ReadWorkMetrics::from(endpoint_metrics);
    let changes = after.changes_since(before).unwrap();
    assert!(changes.iter().any(|change|matches!(change,RecoveryConflictChange::Observed{kind:PostgresRecoveryConflictKind::Lock,change,..} if change.parse::<u64>().is_ok_and(|count|count>0))),"same-reset native conflict deltas use two actual native points, not a fabricated source answer");
    let (ended, ended_metrics, ended_queries) = Box::pin(ended_source(fixture, &request)).await;
    assert_eq!(ended.membership, FocusedRequestMembership::NotObserved);
    assert!(ended.native_blocking_readers().is_empty());
    assert!(ended.before.is_none() && ended.after.is_none());
    assert_eq!(ended.binding, FocusedRequestBinding::ParticipantChanged);
    Box::pin(fixture.retire_reader()).await;
    let (missing, missing_metrics, missing_queries) = Box::pin(ended_source(fixture, &request)).await;
    assert_eq!(missing.binding, FocusedRequestBinding::ParticipantMissing);
    assert_eq!(missing.membership, FocusedRequestMembership::NotObserved);
    assert!(missing.native_blocking_readers().is_empty());

    // No new canonical child answer is installed for this manual ended-identity qualification probe.
    assert_eq!(history.latest.source_reads.get(QUESTION), Some(stage));
    write_receipt(RecoveryReceipt {
        plan: &plan,
        events: &events,
        normal_source_queries,
        point,
        oracle,
        timeout: &timeout,
        cancelled: &cancelled,
        short_caller: &short_caller,
        missing_metrics: &missing_metrics,
        missing_queries,
        changes: &changes,
        endpoint_metrics: &endpoint_metrics,
        endpoint_queries,
        ended_metrics: &ended_metrics,
        ended_queries,
        incident,
    });
    drop(outbox);
    let mut reopened = Outbox::open(crate::capture_fixture_roster(), &outbox_path).unwrap();
    for event in &events {
        reopened.verify(&event.capture.as_ref().unwrap().observation_id).await.unwrap();
    }
}
fn verify_gold(incident: &DerivedIncident, victim: &ActivityObservation, readers: &[RecoveryReaderEvidence]) {
    assert!(incident.with(Role::Affected).into_iter().any(|one| synthesis::ran(one, victim)));
    assert_eq!(incident.with(Role::Holder).len(), usize::from(!readers.is_empty()));
    assert!(incident.blames_no_statement(), "what a reader runs now isn't the statement that took the lock");
    assert!(!incident.others().is_empty(), "the readers on the secondary are shown");
    assert!(!incident.claimed().is_empty());
    assert!(!incident.developer_action.is_empty() && !incident.verification.is_empty());
}
struct RecoveryReceipt<'a> {
    plan: &'a Enrollment,
    events: &'a [FleetCollectionEvent],
    normal_source_queries: u32,
    point: &'a ReplicaPoint,
    oracle: bool,
    timeout: &'a ReadWorkMetrics,
    cancelled: &'a ReadWorkMetrics,
    short_caller: &'a ReadWorkMetrics,
    missing_metrics: &'a ReadWorkMetrics,
    missing_queries: u32,
    changes: &'a [RecoveryConflictChange],
    endpoint_metrics: &'a ReadWorkMetrics,
    endpoint_queries: u32,
    ended_metrics: &'a ReadWorkMetrics,
    ended_queries: u32,
    incident: &'a DerivedIncident,
}
fn write_receipt(receipt: RecoveryReceipt<'_>) {
    let ceilings: Vec<_> = receipt.events.iter().map(|event| most_queries(&event.schedule)).collect();
    owned::write_automatic_receipt("readable-secondary","automatic-native-recovery.json",&serde_json::json!({
        "native_timeout_metrics":receipt.timeout,"native_cancelled_caller_metrics":receipt.cancelled,
        "strict_caller_eight_metrics":receipt.short_caller,"missing_original_metrics":receipt.missing_metrics,"missing_original_queries_including_setup":receipt.missing_queries,
        "normal_enrollment":receipt.plan.summary,"events":receipt.events,
        "normal_source_capture_count":receipt.events.len(),"normal_source_query_cap_including_setup":ceilings.iter().sum::<u32>(),
        "normal_source_query_ceilings_including_setup":ceilings,"focused_event_index":receipt.events.len()-1,
        "replay_conflict_started_after":ACTIVITY,"relation_oracle_phase":"after-focused",
        "strict_caller_eight_phase":"after-focused","second_runner_restores_same_journal_and_outbox":true,
        "normal_source_queries_including_setup":receipt.normal_source_queries,
        "source_point":receipt.point,"independent_native_relation_edge":receipt.oracle,
        "same_reset_native_changes_across_actual_points":receipt.changes,"qualification_endpoint_metrics":receipt.endpoint_metrics,"qualification_endpoint_queries_including_setup":receipt.endpoint_queries,
        "ended_identity_metrics":receipt.ended_metrics,"ended_identity_queries_including_setup":receipt.ended_queries,"stored_incident":receipt.incident,
        "threshold_running_ms":LONG_AFTER_MS,"activity_polls_before_the_question":polls_until_the_incident(),
        "source_query_ceiling_including_setup":9,"source_cpu":null,"source_cost_measured":false,
        "cross_point_delta_is_not_one_capture":true,"default_cadence_recovery_not_exercised":true,
    })).unwrap();
}
#[test]
fn native_recovery_orchestration_has_bounded_concrete_future_storage() {
    fn size<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> (usize, usize) {
        (std::mem::size_of::<F>(), std::mem::size_of::<F::Output>())
    }
    let (future, output) = size(|fixture: &'static mut ReadableSecondaryFixture| prove(fixture));
    assert!(future <= 32 * 1024, "actual recovery body future is {future} bytes");
    assert!(output <= 8);
    let (probe, output) = size(|fixture: &'static mut ReadableSecondaryFixture| prove_endpoint(fixture));
    assert!(probe <= 32 * 1024, "actual endpoint probe future is {probe} bytes");
    assert!(output <= 8);
    let (outer, output) =
        size(|()| ReadableSecondaryFixture::run("readable-secondary", MEASURED, |fixture| Box::pin(prove(fixture))));
    assert!(outer <= 32 * 1024, "actual fixture outer future is {outer} bytes");
    assert!(output <= 8);
}

async fn short_caller_source(fixture: &ReadableSecondaryFixture, request: &CollectionRequest) -> ReadWorkMetrics {
    owned::case::require_active(&fixture.cancellation).unwrap();
    let mut strict = request.clone();
    strict.budget.max_queries = 8;
    let provider = crate::registry::provider(&fixture.specification).unwrap();
    let mut source =
        provider.telemetry().unwrap().telemetry_source(crate::TelemetryRequest::Ordinary(&strict)).unwrap();
    let error = source.describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    let queries = source.query_count();
    assert_eq!(queries, 8, "setup is inside the caller's ceiling; final native proof cannot be skipped");
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), queries);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    let metrics = source.read_metrics().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    metrics
}

async fn ended_source(
    fixture: &ReadableSecondaryFixture,
    request: &CollectionRequest,
) -> (ReplicaPoint, ReadWorkMetrics, u32) {
    owned::case::require_active(&fixture.cancellation).unwrap();
    let provider = crate::registry::provider(&fixture.specification).unwrap();
    let mut source =
        provider.telemetry().unwrap().telemetry_source(crate::TelemetryRequest::Ordinary(request)).unwrap();
    let result = async {
        let description = source.describe().await?;
        let CollectionRead::Page { records, next_cursor: None } =
            source.read_page(TelemetryStream::OperationalSamples, None).await?
        else {
            return Err(CollectionStop::InvalidPage.error());
        };
        let [
            TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                        culprit_postgres_knowledge::facts::PostgresFact::ReadableSecondaryRecovery(point),
                    )),
                ..
            }),
        ] = records.as_slice()
        else {
            return Err(CollectionStop::InvalidPage.error());
        };
        assert!(description.matches_recovery(&point.verified_window().unwrap()));
        assert_eq!(source.finish().await?, SourceCompletion::Verified);
        Ok::<_, culprit_model::error::Error>(point.as_ref().clone())
    }
    .await;
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    let queries = source.query_count();
    let metrics = source.read_metrics().unwrap();
    assert!(!metrics.has_unconfirmed_work());
    assert_eq!(queries, 6);
    (result.unwrap(), metrics, queries)
}
