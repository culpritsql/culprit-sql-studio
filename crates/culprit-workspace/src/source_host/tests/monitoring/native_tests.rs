//! Real source-owned admission through normal enrollment, the fleet controller and the sealed Outbox.

use super::*;
use crate::checks_synthesis::case_reading::Claimed;
use crate::{NewConnection, secrets::Memory};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{AuthKind, Environment};
use culprit_model::{
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    plan::DefinitionPayload,
};
use culprit_native_collector::collector::{
    fleet::{FleetJournal, FleetRunner},
    outbox::DiagnosticInput,
};
use culprit_postgres_provider::native_test_support::{self as owned, AutomaticCase, MaintenanceFixture, case};
use culprit_protocol::{
    ActivityWaitOwner, CollectionBudget, CollectionStatus, CollectionSubject, DiagnosticLifecycle,
    FleetCollectionEvent, OutboxLimits, collector_fleet::MonitoringPolicy,
};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

const NATIVE_CONNECTION: &str = "owned-builtin-pg";
const BASELINES: [&str; 5] =
    ["postgres.activity", "postgres.indexes", "postgres.settings", "postgres.statement-counters", "postgres.tables"];
const SOURCE_CAPTURE_CAP: usize = BASELINES.len() + 2; // One blocking investigation and one recovery sample.

/// The statement counters can ask one question more: which statements to list on a crowded server. A poll can ask two
/// more: about whoever is in the way, and about the texts.
fn most_queries(schedule: &str) -> u32 {
    match schedule {
        "postgres.blocking" => super::BLOCKING_QUERIES,
        "postgres.readable-secondary-recovery" => 9,
        "postgres.activity" => 8,
        "postgres.statement-counters" => 7,
        // Enough for a long list in parts.
        "postgres.tables" | "postgres.indexes" => 115,
        _ => 6,
    }
}

use super::native_support::{archive, default_period, history, synthesis, told};
mod counted_work;
mod readable_secondary;
mod releases;
mod row_wait;
mod settings;

#[tokio::test]
#[ignore = "requires the nonce-owned PostgreSQL18 fixture and explicit private safety receipt directory"]
async fn normal_builtin_pg_enrollment_automatically_explains_one_native_lock_incident_without_a_cost_receipt() {
    MaintenanceFixture::run_automatic(AutomaticCase::Focused, |fixture| Box::pin(prove(fixture, false))).await;
}

#[tokio::test]
#[ignore = "requires the nonce-owned PostgreSQL18 fixture and explicit private safety receipt directory; waits for the next activity poll"]
async fn normal_builtin_pg_incident_resolves_at_the_real_default_cadence_and_retains_the_original_answer() {
    MaintenanceFixture::run_automatic(AutomaticCase::DefaultCadenceRecovery, |fixture| Box::pin(prove(fixture, true)))
        .await;
}

fn configured(fixture: &MaintenanceFixture, directory: &Path) -> (CollectorConfig, Workspace, Enrollment) {
    configured_spec(&fixture.specification, "CULPRIT_PREVIEW_PG_PASSWORD", directory)
}
fn configured_spec(
    source: &culprit_protocol::connection::ConnectionSpec,
    password_env: &str,
    directory: &Path,
) -> (CollectorConfig, Workspace, Enrollment) {
    let (config, workspace) = configured_workspace(source, password_env, directory, NATIVE_CONNECTION);
    let plan = Enrollment::resolve(&workspace, &config).unwrap();
    let mut enrolled = plan.summary.automatic.iter().map(|source| source.recipe_id.as_str()).collect::<Vec<_>>();
    enrolled.sort_unstable();
    assert_eq!(enrolled, BASELINES);
    assert!(
        !plan.summary.gaps.iter().any(|gap| { gap.recipe_id.as_deref().is_some_and(|id| BASELINES.contains(&id)) })
    );
    let inventory = plan.inventory.as_ref().unwrap();
    assert_eq!(inventory.targets[0].schedules.len(), BASELINES.len());
    for schedule in &inventory.targets[0].schedules {
        assert_eq!(schedule.every_seconds, default_period(&schedule.id), "{}", schedule.id);
        assert_eq!(schedule.budget.max_queries, most_queries(&schedule.id));
    }
    let schedule = inventory.targets[0].schedules.iter().find(|schedule| schedule.id == "postgres.activity").unwrap();
    let ScheduledCollection::Activity { policy } = &schedule.collection else { panic!() };
    assert_eq!(policy.blocked_after_ms, 30_000, "native acceptance pays the actual standard attention threshold");
    assert_eq!(policy.running_after_ms, None, "nobody chose a value");
    let backend = plan.backend(&workspace);
    assert_eq!(
        backend
            .investigation_budget(NATIVE_CONNECTION, &CollectionSubject::Database, TelemetryCollection::Activity)
            .unwrap(),
        Some(CollectionBudget::default())
    );
    assert!(
        plan.profiles.values().all(|profile| profile.qualification().is_none() && profile.builtin_policy().is_some())
    );
    (config, workspace, plan)
}

fn configured_workspace(
    source: &culprit_protocol::connection::ConnectionSpec,
    password_env: &str,
    directory: &Path,
    connection: &str,
) -> (CollectorConfig, Workspace) {
    let mut config = super::super::config(directory);
    config.source_credentials.clear();
    config.monitoring = MonitoringPolicy::Standard { budget: CollectionBudget::default() };
    let target = &mut config.inventory.targets[0];
    target.id = connection.into();
    target.connection = connection.into();
    target.admission_group = "owned-native-instance".into();
    target.schedules.clear();
    let workspace =
        Workspace::open_in(&config.workspace, std::sync::Arc::new(culprit_portable_roster::builtin_roster()))
            .with_secrets(Arc::new(Memory::default()))
            .unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: connection.into(),
            input: format!(
                "postgres://{}@127.0.0.1:{}/{}?sslmode=disable",
                source.user.as_ref().unwrap(),
                source.port.unwrap(),
                source.database.as_ref().unwrap()
            )
            .into(),
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            environment: Environment::Local,
            auth: Some(AuthKind::PASSWORD),
            password_env: Some(password_env.into()),
            ..Default::default()
        })
        .unwrap();
    (config, workspace)
}

async fn step(runner: &mut FleetRunner<'_>, cancellation: &CancellationToken, events: &mut Vec<FleetCollectionEvent>) {
    step_within(SOURCE_CAPTURE_CAP, runner, cancellation, events).await;
}

/// `most` is how many reads the whole test may take.
async fn step_within(
    most: usize,
    runner: &mut FleetRunner<'_>,
    cancellation: &CancellationToken,
    events: &mut Vec<FleetCollectionEvent>,
) {
    case::require_active(cancellation).unwrap();
    let result = runner
        .run(cancellation, Some(1), |event| {
            assert!(events.len() < most);
            events.push(event.clone());
            Ok(())
        })
        .await
        .unwrap();
    let schedules: Vec<_> = events.iter().map(|event| event.schedule.as_str()).collect();
    assert_eq!(
        (result.attempts, result.complete, result.incomplete),
        (1, 1, 0),
        "{schedules:?} ended with {:?}",
        events.last()
    );
}

/// Everything but another poll may take its turn while an incident waits for its question or its next poll.
/// Another poll in between would mean that the first one opened no incident.
fn only_baselines_may_come_between(events: &[FleetCollectionEvent]) {
    let schedules: Vec<_> = events.iter().map(|event| event.schedule.as_str()).collect();
    let others = BASELINES.iter().filter(|read| **read != "postgres.activity");
    assert!(schedules.last().is_some_and(|last| others.clone().any(|read| read == last)), "{schedules:?}");
}

async fn prove(fixture: &mut MaintenanceFixture, recover_at_default_cadence: bool) {
    fixture.prepare().await;
    fixture.wait_for_writer().await;
    // A shorter wait opens no incident yet, and the next poll comes a minute later.
    fixture.wait_until_blocked_for(Duration::from_millis(WaitLimit::WAIT.lasts_ms)).await;
    // Default attention/cadence remain unchanged; the existing controller independently admits LockWait.
    case::require_active(&fixture.cancellation).unwrap();
    let case_name = if recover_at_default_cadence { "builtin-recovery" } else { "builtin-safety" };
    let directory = owned::automatic_directory(case_name).unwrap();
    let (config, workspace, plan) = configured(fixture, &directory);
    let inventory = plan.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&directory.join("fleet"), inventory, &config.shard).await.unwrap();
    let outbox_path = directory.join("outbox");
    let mut outbox = Outbox::create(crate::capture_fixture_roster(), &outbox_path, OutboxLimits::default()).unwrap();
    // Normal default composition is installed before the fleet can commit native/diagnostic originals.
    let synthesis =
        Box::new(synthesis::NativeSynthesis::install(&mut outbox, &workspace, &fixture.cancellation).await.unwrap());
    let backend = plan.backend(&workspace);
    let started = tokio::time::Instant::now();
    let mut events = Vec::new();
    {
        let mut runner = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox).unwrap();
        step(&mut runner, &fixture.cancellation, &mut events).await;
        assert_eq!(events[0].schedule, "postgres.activity");
        loop {
            step(&mut runner, &fixture.cancellation, &mut events).await;
            if events.last().unwrap().schedule == "postgres.blocking" {
                break;
            }
            only_baselines_may_come_between(&events);
        }
        fixture.release_and_complete().await;
        if recover_at_default_cadence {
            loop {
                step(&mut runner, &fixture.cancellation, &mut events).await;
                if events.last().unwrap().schedule == "postgres.activity" {
                    break;
                }
                only_baselines_may_come_between(&events);
            }
            assert!(started.elapsed() >= Duration::from_secs(MIN_ACTIVITY_POLL_SECONDS.into()));
        }
    }
    let baseline_capture = events[0].capture.as_ref().unwrap();
    let focused_capture =
        events.iter().find(|event| event.schedule == "postgres.blocking").unwrap().capture.as_ref().unwrap();
    let recovery_capture = recover_at_default_cadence.then(|| events.last().unwrap().capture.as_ref().unwrap());
    let baseline = Box::new(
        outbox.diagnostic_input(&baseline_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
    );
    let current = Box::new(
        outbox.diagnostic_input(&focused_capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
    );
    verify_original(fixture, &baseline, &current);
    let focused_manifest = Box::new(outbox.verify(&focused_capture.observation_id).await.unwrap());
    let lineage = focused_manifest.investigation.as_ref().unwrap();
    let intent = lineage.intent_for_source(&current.source).unwrap();
    assert!(matches!(intent.qualification, RecipeExecutionAdmission::BuiltinSafety { .. }));
    assert!(intent.qualification.cost_evidence().is_none());
    assert_eq!(intent.qualification.budget().max_queries, super::BLOCKING_QUERIES);
    let victim=baseline.rows.iter().find(|row|matches!(&row.row.record,TelemetryRecord::Activity(activity) if activity.key.session.id==fixture.builder_pid.to_string())).unwrap();
    let first = victim.reference.clone();
    let TelemetryRecord::Activity(victim) = &victim.row.record else { panic!() };
    let victim = victim.clone();
    let owner = baseline
        .rows
        .iter()
        .find_map(|row| match &row.row.record {
            TelemetryRecord::Activity(activity) if activity.key.session.id == fixture.holder_pid.to_string() => {
                Some(activity.key.session.clone())
            }
            _ => None,
        })
        .unwrap();
    let mut source_queries = 0;
    let mut originals = Vec::new();
    for event in &events {
        let capture = event.capture.as_ref().unwrap();
        let manifest = outbox.verify(&capture.observation_id).await.unwrap();
        assert_eq!(manifest.status, CollectionStatus::Complete);
        let metrics = manifest.read_metrics.as_ref().unwrap();
        assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
        assert_eq!((metrics.active_tasks, metrics.untracked_tasks), (0, 0));
        assert_eq!(
            metrics.templates.iter().map(|template| template.completed_tasks).sum::<u32>(),
            manifest.source_queries
        );
        assert_eq!(manifest.request.budget.max_queries, most_queries(&event.schedule));
        assert!(manifest.source_queries <= manifest.request.budget.max_queries);
        source_queries += manifest.source_queries;
        originals
            .push(serde_json::json!({ "capture": capture, "source_queries_including_setup": manifest.source_queries,
            "source": manifest.description, "read_metrics": metrics }));
    }
    let source_query_cap = events.iter().map(|event| most_queries(&event.schedule)).sum::<u32>();
    assert!(source_queries <= source_query_cap);
    // Working checkpoints retire resolved episodes. Their canonical revision files remain the authority.
    let mut archive = archive::NativeArchive::create(&directory, &fixture.cancellation).await.unwrap();
    let mut revisions = Vec::new();
    let mut recovery_original = None;
    for entry in archive::retained(&outbox, &fixture.cancellation).await.unwrap() {
        assert_ne!(entry.request.collection(), TelemetryCollection::DerivedDiagnosis);
        let captured = Box::pin(archive.capture(&outbox, &entry, &fixture.cancellation)).await.unwrap();
        if recovery_capture == Some(&captured.original.capture) {
            recovery_original = Some(Box::new(captured));
        } else {
            revisions.extend(captured.revisions);
        }
    }
    let history = Box::new(history::for_episode(&revisions, &intent.episode_id, &first).unwrap());
    assert_eq!(history.first.first, first);
    assert_eq!(history.latest.first, first);
    assert!(matches!(history.latest.report, Some(DiagnosticReport::Blocking { .. })));
    assert!(history.latest.investigation_event.is_some());
    let active = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 20).await.unwrap();
    let active =
        active.checkpoints.iter().flat_map(|point| &point.episodes).any(|episode| episode.id == history.first.id);
    if recover_at_default_cadence {
        assert_eq!(history.latest.lifecycle, DiagnosticLifecycle::Resolved);
        assert!(!active, "resolved working state retires while immutable history remains");
        let proof = history.latest.recovery.as_ref().unwrap();
        let recovered = recovery_original.as_ref().unwrap();
        assert_eq!(proof.capture(), &recovered.original);
        assert_eq!(Some(&proof.capture().capture), recovery_capture);
        assert!(history.latest.matches_recovery_header(proof, &recovered.source, &recovered.original, None));
    } else {
        assert!(active);
        assert!(history.latest.recovery.is_none(), "actor cleanup is not a controller recovery observation");
    }
    let stored_incidents = synthesis.drain(&mut outbox, &mut archive, &fixture.cancellation).await.unwrap();
    let expected_revision = history.references.last().unwrap();
    let incident = stored_incidents.iter().find(|incident| incident.revision_reference == *expected_revision).unwrap();
    let expected_phase = culprit_model::t!("view.maintenance_progress.wait.writers_before_build");
    assert!(incident.claimed().contains(&expected_phase));
    synthesis::verify_incident(incident, &history.latest, expected_revision, &victim, &owner, focused_capture);
    let pages = Box::pin(archive.told_about(NATIVE_CONNECTION)).await;
    told::names_the_session_and_no_statement(&pages, incident, &owner, &victim, "items SET value=value+");
    assert_eq!(
        stored_incidents.iter().filter(|incident| incident.entry.episode_id == history.first.id).count(),
        history.references.len()
    );
    assert!(
        history
            .references
            .iter()
            .all(|reference| stored_incidents.iter().any(|incident| incident.revision_reference == *reference))
    );
    let stored_summary = stored_incidents
        .iter()
        .map(|incident| {
            serde_json::json!({
                "episode_id":incident.entry.episode_id,"revision_id":incident.entry.revision_id,
                "revision":incident.entry.revision,"lifecycle":incident.entry.lifecycle,
                "revision_reference":incident.revision_reference,"attribution_status":incident.case.status,
                "participants":incident.case.participants.entries.iter().map(|one|(&one.actor,&one.roles)).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    owned::write_automatic_receipt(
        case_name,
        "automatic-source-incident.json",
        &serde_json::json!({
            "normal_enrollment": plan.summary, "events": events,
            "original_incident": history.latest, "originals": originals,
            "retained_revision_references":history.references,"stored_incidents":stored_summary,
            "installed_default_checks_synthesizer":true,"stored_output_native_queries":0,
            "controller_elapsed_ms": started.elapsed().as_millis().to_string(),
            "default_attention_ms": 30_000, "activity_period_seconds": MIN_ACTIVITY_POLL_SECONDS,
            "trigger": "lock-wait-limit", "trigger_limit_ms": WaitLimit::WAIT.lasts_ms,
            "source_capture_cap": if recover_at_default_cadence { SOURCE_CAPTURE_CAP } else { SOURCE_CAPTURE_CAP - 1 },
            "source_query_cap_including_each_setup": source_query_cap,
            "native_source_queries_including_setup": source_queries,
            "default_cadence_recovery_exercised": recover_at_default_cadence,
            "measured_cpu": null, "measured_cost_qualification": false,
        }),
    )
    .unwrap();
    // Close/reopen authenticates the same sealed originals after native actor retirement, without another login.
    drop(outbox);
    let mut reopened = Outbox::open(crate::capture_fixture_roster(), &outbox_path).unwrap();
    for event in &events {
        reopened.verify(&event.capture.as_ref().unwrap().observation_id).await.unwrap();
    }
}

fn verify_original(fixture: &MaintenanceFixture, baseline: &DiagnosticInput, current: &DiagnosticInput) {
    assert!(baseline.parent.capture.revision.is_some() && current.parent.capture.revision.is_some());
    let SourceObservation::Activity {
        snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), ..
    } = &current.source.observation
    else {
        panic!()
    };
    assert_eq!(result.binding, FocusedRequestBinding::Matched);
    assert_eq!(result.membership, FocusedRequestMembership::Observed);
    assert_eq!(result.request_end, BlockingRequestState::SameStatement);
    assert!(!snapshot.coverage.complete_scope, "selected closure is not a complete database roster");
    let original = baseline.rows.iter().find(|row| {
        matches!(&row.row.record, TelemetryRecord::Activity(activity) if activity.key.session.id == fixture.builder_pid.to_string())
    }).unwrap();
    let TelemetryRecord::Activity(original_row) = &original.row.record else { panic!() };
    assert_eq!(result.focus.parent, original.reference);
    assert_eq!(result.focus.original.key, original_row.key);
    assert_eq!(result.focus.statement_identity, original_row.statement_identity);
    let rows = current
        .rows
        .iter()
        .map(|row| {
            let TelemetryRecord::Activity(activity) = &row.row.record else { panic!() };
            ActivityFrameRow { observation: activity, reference: Some(&row.reference) }
        })
        .collect::<Vec<_>>();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(
        &current.source,
        &rows,
        true,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    assert_eq!(report.original, original.reference);
    assert!(report.context.has_qualified_local_owner());
    let original_holder = baseline
        .rows
        .iter()
        .find_map(|row| match &row.row.record {
            TelemetryRecord::Activity(activity) if activity.key.session.id == fixture.holder_pid.to_string() => {
                Some(activity.as_ref())
            }
            _ => None,
        })
        .unwrap();
    assert!(report.relationships.iter().any(|edge| {
        edge.waiter == original_row.key
            && edge.owner_observed
            && matches!(&edge.owner, ActivityWaitOwner::Session { id, generation: Some(generation) }
                if id == &original_holder.key.session.id && generation == &original_holder.key.session.generation)
    }));
    let owner =
        rows.iter().find(|row| row.observation.key.session.id == fixture.holder_pid.to_string()).unwrap().observation;
    assert!(owner.key.request.is_none() && owner.statement_identity.is_none());
    assert!(
        matches!(owner.statement, DefinitionPayload::Unavailable { .. }),
        "an idle owner's previous SQL is not current executor proof"
    );
}

#[test]
fn the_native_body_owns_concrete_future_storage_with_no_inline_completed_diagnostic_output() {
    fn size<A, F: std::future::Future>(_: impl FnOnce(A) -> F) -> (usize, usize) {
        (std::mem::size_of::<F>(), std::mem::size_of::<F::Output>())
    }
    let (future, output) = size(|fixture: &'static mut MaintenanceFixture| prove(fixture, false));
    assert!(future <= 64 * 1024, "actual native body future is {future} bytes");
    assert!(output <= 8);
    let _boxed: fn(&mut MaintenanceFixture) -> Pin<Box<dyn Future<Output = ()> + '_>> =
        |fixture| Box::pin(prove(fixture, false));
}
