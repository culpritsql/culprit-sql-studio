//! File feeds published through a saved route.
use super::*;
use culprit_core::telemetry::EngineCondition;
use culprit_model::error_detail::CollectionStop;
use culprit_native_collector::collector_service::test_support::file_feed::{Fixture, line, line_of_today, long_line};
use culprit_postgres_knowledge::own_conditions::PostgresOriginalCondition;
use culprit_protocol::OutboxCaptureState;
use std::fs;

#[tokio::test]
async fn explicit_fleet_capture_needs_only_a_saved_route_and_reopens_the_original_after_disconnect() {
    use crate::{NewConnection, Workspace};
    use culprit_model::{AuthKind, Environment};
    use culprit_native_collector::collector::fleet::{FleetJournal, FleetRunner};
    let fixture = Fixture::new();
    let mut config = config(fixture.dir.path());
    let workspace =
        Workspace::open_in(&config.workspace, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    workspace
        .connections()
        .add(NewConnection {
            name: "postgres".into(),
            input: "postgresql://monitor@127.0.0.1:1/postgres".into(),
            environment: Environment::Development,
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            database: None,
            user: None,
            password: None,
            password_env: None,
            auth: Some(AuthKind::PASSWORD),
            security: None,
            ssh: None,
        })
        .unwrap();
    let connection_id = workspace.connections().id("postgres").unwrap();
    let target = &mut config.inventory.targets[0];
    target.id = fixture.feed.config.target.clone();
    target.connection = "postgres".into();
    target.subject = fixture.request.subject.clone();
    target.schedules[0].collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::NativeFailures };
    config.file_feeds.push(fixture.feed.config.clone());
    config.source_credentials.clear();
    let enrollment = Enrollment::resolve(&workspace, &config).unwrap();
    let backend = enrollment.backend(&workspace);
    let mut outbox = fixture.outbox().await;
    // The first failure has a long statement, which may not hide those behind it.
    let log = [long_line(200_000), line_of_today("40P01"), line_of_today("53200")];
    fs::write(fixture.path("current.json"), log.concat()).unwrap();
    fixture.inventory(&[(0, "current.json", None)]);
    let inventory = enrollment.inventory.as_ref().unwrap();
    let journal = FleetJournal::open(&fixture.path("fleet"), inventory, &config.shard).await.unwrap();
    let mut events = Vec::new();
    let summary = FleetRunner::new(&backend, inventory, &config.shard, &journal, &mut outbox)
        .unwrap()
        .run(&CancellationToken::new(), Some(1), |event| {
            events.push(event.clone());
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(summary.complete, 1, "{events:?}");
    let capture = events.pop().unwrap().capture.unwrap();
    fs::remove_file(fixture.path("current.json")).unwrap();
    drop(outbox);
    let outbox = Outbox::open(crate::capture_fixture_roster(), &fixture.path("outbox")).unwrap();
    let checkpoints = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
    assert_eq!(checkpoints.checkpoints.len(), 1);
    assert_eq!(checkpoints.checkpoints[0].input.capture, capture);
    let status = outbox.status(16, None).await.unwrap();
    let diagnosis = status.entries.iter().find(|e| e.request.collection() == TelemetryCollection::Diagnostics).unwrap();
    let budget = culprit_native_collector::collector::outbox::CompletedCaptureBudget::default();
    let operation = culprit_model::limits::OperationGuard::new(budget.timeout).unwrap();
    let references = outbox
        .delivery()
        .with_completed_diagnostics(
            culprit_native_collector::collector::outbox::CompletedCaptureLookup {
                connection_id: &connection_id,
                observation_id: &diagnosis.capture.observation_id,
            },
            budget,
            operation.handle(),
            (),
            |original| {
                let references = original
                    .records()
                    .iter()
                    .filter_map(|row| match &row.record {
                        TelemetryRecord::Operational(culprit_core::Observation {
                            body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                            ..
                        }) if matches!(
                            revision.episode.signal,
                            DiagnosticSignal::OriginalObservation {
                                condition: DiagnosticOriginalCondition::Engine(EngineCondition::Postgres(
                                    PostgresOriginalCondition::Failure { .. }
                                )),
                                ..
                            }
                        ) =>
                        {
                            Some(revision.episode.first.clone())
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                Ok(references)
            },
        )
        .await
        .unwrap();
    // The order of the two incidents changes from run to run.
    let mut errors = Vec::new();
    for reference in &references {
        assert_eq!(reference.capture, capture);
        let (_, original) = outbox.diagnostic_evidence(reference).await.unwrap();
        let native = serde_json::to_value(original.record).unwrap().to_string();
        errors.extend(["40P01", "53200"].into_iter().filter(|error| native.contains(error)));
    }
    errors.sort_unstable();
    assert_eq!(errors, ["40P01", "53200"]);
}

#[tokio::test]
async fn a_revoked_route_cannot_publish_the_completed_file_page_or_move_its_position() {
    let fixture = Fixture::new();
    let event = line("53200");
    fs::write(fixture.path("first.json"), &event).unwrap();
    fixture.inventory(&[(0, "first.json", None)]);
    let workspace =
        Workspace::open_in(fixture.path("workspace"), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let name = "route";
    workspace
        .connections()
        .add(crate::NewConnection {
            name: name.into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            auth: Some(culprit_model::AuthKind::NONE),
            ..Default::default()
        })
        .unwrap();
    let connections = workspace.connections();
    let route = connections.saved_route(name).unwrap().for_collection();
    let mut outbox = fixture.outbox().await;
    let lease = outbox
        .reserve_saved(
            name,
            &fixture.request,
            culprit_native_collector::collector::outbox::CaptureRoute {
                id: &route.stored.id,
                generation: &route.stored.generation,
            },
        )
        .await
        .unwrap();
    let authority = crate::connection::CaptureRoutePublication::new(connections.durable_routes(), route);
    let (page, rows) = fixture.read().unwrap();
    assert_eq!(rows.len(), 1);
    workspace.connections().set_environment(name, culprit_model::Environment::Production).unwrap();
    let error = lease.finish_file_page(page, rows, authority).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert!(outbox.file_feed_position(&fixture.feed.id).await.unwrap().is_none());
    let status = outbox.status(8, None).await.unwrap();
    assert_eq!(status.ready, 0);
    assert_eq!(status.entries[0].state, OutboxCaptureState::Incomplete);
}
