//! A throttled log write and the components that were read after it, from their originals to the words of the incident.
use super::super::IncidentExplanations;
use crate::{
    ObservationBody,
    evidence::{EvidenceCapture, NativeProjection},
    facts::{EngineFact, MssqlFact},
    telemetry::{
        CollectionDescription, DiagnosticEpisode, DiagnosticSignal, NativeDataset, SnapshotDataset, SourceObservation,
        SourceReadQuestion, SourceReadStageState, StateSnapshotDescription, TelemetryRecord,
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
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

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
async fn throttled_write(native: &str) -> EvidenceCapture {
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
    wait.class = culprit_mssql::activity::waits::activity_wait_class(native);
    wait.native_type = Some(native.into());
    wait.owners.clear();
    ReadOnlyFixture::capture_selected(source, rows, 1, &at, &[EvidenceFamily::ActivityObservations]).await
}

/// The incident that the poll's own row opens.
fn opened(poll: &NativeProjection<'_>) -> DiagnosticEpisode {
    let TelemetryRecord::Activity(waiter) = &poll.records()[0].row().record else { panic!("expected activity") };
    let mut seen = crate::engines::signals::seen_in(&poll.source().target.engine(), waiter);
    let signal = DiagnosticSignal::own(seen.pop().expect("a request that waits to write its log"));
    assert!(seen.is_empty(), "one wait is one trouble");
    let at = culprit_model::UtcInstant::parse(&poll.source().observation.activity().unwrap().at).unwrap();
    DiagnosticEpisode::start(poll.source().diagnostic_scope().unwrap(), signal, at, poll.reference(0).unwrap()).unwrap()
}

/// The databases of a pool share its limit, so whoever waits needn't be the one that writes much.
#[tokio::test]
async fn a_report_says_whose_log_limit_was_reached_and_asks_the_components_only_about_the_database() {
    let shared = "share this limit, so another one can have used it up";
    let roster = culprit_portable_roster::builtin_roster();
    for (native, said, is_shared, asks) in [
        ("LOG_RATE_GOVERNOR", "how fast the database may write its log", false, true),
        ("RBIO_RG_REPLICA", "how fast the database may write its log", false, true),
        ("POOL_LOG_RATE_GOVERNOR", "its resource pool had reached the limit for writing log", true, false),
        ("INSTANCE_LOG_RATE_GOVERNOR", "the server had reached its limit for writing log", true, false),
        ("HADR_THROTTLE_LOG_RATE_GOVERNOR", "doesn't say which limit that was", false, false),
        ("HADR_THROTTLE_LOG_RATE_SEND_RECV_QUEUE_SIZE", "a replica of the database didn't keep up", false, false),
        ("HADR_THROTTLE_LOG_RATE_MISMATCHED_SLO", "a smaller compute size than the primary", false, false),
        ("HADR_THROTTLE_LOG_RATE_LOG_SIZE", "so that the log doesn't run out of space", false, false),
    ] {
        let poll = throttled_write(native).await;
        let poll = poll.verified_original().unwrap();
        let episode = opened(&poll);
        let report = IncidentExplanations::new(&[&poll]).for_episode_in(&episode, &roster).unwrap();
        let victim = report.explanation.victim_summary.expect("the request that waited").render();
        assert!(victim.contains(said) && victim.contains(native), "{victim}");
        assert_eq!(victim.contains(shared), is_shared, "{victim}");
        assert_eq!(victim.contains("pool"), native.starts_with("POOL"), "{victim}");
        let action = report.explanation.action.expect("what helps").render();
        assert_eq!(action.contains("in all databases that share this limit"), is_shared, "{action}");
        let question = SourceReadQuestion::Mssql(MssqlQuestion::HyperscaleLogComponents);
        assert_eq!(episode.source_read_focus(question).unwrap().is_some(), asks, "{native}");
    }
}

#[tokio::test]
async fn a_throttled_log_write_names_the_component_that_allowed_the_least() {
    let poll = throttled_write("LOG_RATE_GOVERNOR").await;
    let poll = poll.verified_original().unwrap();
    let episode = opened(&poll);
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
