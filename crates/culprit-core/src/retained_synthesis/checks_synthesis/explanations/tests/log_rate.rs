//! A throttled log write and the components that were read after it, from their originals to the words of the incident.
use super::super::IncidentExplanations;
use crate::{
    ObservationBody,
    evidence::EvidenceCapture,
    facts::{EngineFact, MssqlFact},
    telemetry::{
        CollectionDescription, DiagnosticEpisode, DiagnosticSignal, EngineSignal, MssqlDiagnosticSignal, NativeDataset,
        SnapshotDataset, SourceObservation, SourceReadQuestion, SourceReadStageState, StateSnapshotDescription,
        TelemetryRecord, WaitingRequest,
    },
    test_support::captures::{self, ReadOnlyFixture},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{
    Counter, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::resources::hyperscale_log_components::{HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{ActivityWaitClass, CollectionTarget, NativeReadContext, SourcePartition};

const MIB: u64 = 1024 * 1024;

fn page_server() -> HyperscaleLogComponent {
    let mut component: HyperscaleLogComponent = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/retained/hyperscale_log_component.json"
    )))
    .unwrap();
    component.role = 6;
    component.current_max_log_rate_bps = Counter::new(12 * MIB);
    component.catchup_distance_bytes = Counter::new(0);
    component.configured_max_log_rate_bps = Some(Counter::new(100 * MIB));
    component
}

/// A request of the component's database that waited for the log rate.
async fn throttled_write() -> EvidenceCapture {
    let (mut source, mut rows) = captures::activity();
    let CollectionTarget::Database(database) = &mut source.target else { panic!("expected a database") };
    database.incarnation = Some(page_server().database_incarnation);
    let engine = database.engine.clone();
    let mut snapshot = source.observation.activity().unwrap().clone();
    source.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("logical-database"),
            native: NativeIdentity::new("primary-replica"),
        }),
        epoch: snapshot.epoch.clone(),
    };
    snapshot.database_writable = Some(true);
    let at = snapshot.at.clone();
    source.observation = SourceObservation::plain_activity(snapshot);
    let TelemetryRecord::Activity(waiter) = &mut rows[0] else { panic!("expected activity") };
    waiter.waiting_on_lock = Some(false);
    let wait = waiter.wait.as_mut().unwrap();
    wait.class = Some(ActivityWaitClass::LogRateGovernance);
    wait.native_type = Some("LOG_RATE_GOVERNOR".into());
    wait.owners.clear();
    ReadOnlyFixture::capture_selected(source, rows, 1, &at, &[EvidenceFamily::ActivityObservations]).await
}

#[tokio::test]
async fn a_throttled_log_write_names_the_component_that_allowed_the_least() {
    let poll = throttled_write().await;
    let poll = poll.verified_original().unwrap();
    let TelemetryRecord::Activity(waiter) = &poll.records()[0].row().record else { panic!("expected activity") };
    let signal =
        DiagnosticSignal::Engine(EngineSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance(WaitingRequest {
            key: waiter.key.clone(),
            statement_identity: waiter.statement_identity.clone(),
            code: None,
        })));
    let opened = culprit_model::UtcInstant::parse(&poll.source().observation.activity().unwrap().at).unwrap();
    let episode =
        DiagnosticEpisode::start(poll.source().diagnostic_scope().unwrap(), signal, opened, poll.reference(0).unwrap())
            .unwrap();
    let question = SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents);
    let focus = episode.source_read_focus(question).unwrap().unwrap();
    let read_at = "2020-01-01T12:00:02Z";
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition: SourcePartition::Target,
        source: HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents)),
                records: 1,
                observed_from: read_at.into(),
                observed_until: read_at.into(),
                sources: vec![StateSourceCoverage::collected(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 1)],
            },
            question,
            focus.key().unwrap(),
            NativeReadContext {
                observed_from: read_at.into(),
                observed_until: read_at.into(),
                ..poll.source().source_read_context().unwrap()
            },
        ),
    };
    let component = page_server();
    let row = TelemetryRecord::Operational(crate::Observation::sample(
        HYPERSCALE_LOG_COMPONENTS_SOURCE,
        component.key().unwrap(),
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::HyperscaleLogComponent(Box::new(component)))),
    ));
    let read =
        ReadOnlyFixture::capture_selected(source, vec![row], 2, read_at, &[EvidenceFamily::OperationalSamples]).await;
    let read = read.verified_original().unwrap();
    let answer = focus
        .answer_from_originals(
            poll.source(),
            poll.records()[0].row(),
            read.source(),
            read.original(),
            &[(&read.reference(0).unwrap(), read.records()[0].row())],
        )
        .unwrap();
    let history = answer.history();
    assert!(history.iter().any(|reason| reason.render().contains("allows 12.0 MB/s of new log")), "{history:?}");

    let answered = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) })
        .unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let explanation =
        IncidentExplanations::new(&[&poll, &read]).for_episode_in(&answered, &roster).unwrap().explanation;
    let claims = explanation.claims.iter().map(|(_, claim)| claim.render());
    let mechanism = claims.collect::<Vec<_>>().join("\n");
    assert!(mechanism.contains("allows 12.0 MB/s of new log") && mechanism.contains("100 MB/s"), "{mechanism}");
    assert!(!mechanism.contains("not known"), "{mechanism}");
    assert!(explanation.action.is_some() && explanation.verify.is_some());
    let victim = explanation.victim_summary.expect("the request that waited").render();
    assert!(victim.contains("how fast the database may write its log (LOG_RATE_GOVERNOR)"), "{victim}");

    let open = IncidentExplanations::new(&[&poll]).for_episode_in(&episode, &roster).unwrap().explanation;
    assert_eq!(open.victim_summary.unwrap().render(), victim);
    let is_unknown =
        |limit: &culprit_model::i18n::Message| limit.render().starts_with("The cause of this wait is not known yet.");
    assert!(open.limitations.iter().any(is_unknown), "{:?}", open.limitations);
    assert!(!explanation.limitations.iter().any(is_unknown), "{:?}", explanation.limitations);
}
