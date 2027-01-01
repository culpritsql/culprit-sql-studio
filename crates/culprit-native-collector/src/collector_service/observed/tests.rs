use super::*;
use crate::collector::delivery::object_store::NativeRecovery;
use crate::collector::{
    delivery::{journal::DeliveryJournal, object_store::files::FileObjects},
    outbox::{EvidenceRead, Outbox},
};
use culprit_collector::delivery::recovery::too_large;
use culprit_evidence::delivery::contract::Contract;
use culprit_model::error_detail::OutboxProblem;
use std::sync::Mutex;

#[derive(Default)]
struct Told {
    unusable: Mutex<Vec<&'static str>>,
    gaps: Mutex<Vec<MonitoringGap>>,
    statuses: Mutex<Vec<serde_json::Value>>,
    outages: Mutex<Vec<Option<Option<String>>>>,
}
impl ServiceReporter for Told {
    fn periodic(&self, status: &crate::collector::health::ServiceStatus) -> Result<()> {
        self.statuses.lock().unwrap().push(serde_json::to_value(status).unwrap());
        Ok(())
    }
    fn evidence_unusable(&self, evidence: &UnusableEvidence) -> Result<()> {
        self.unusable.lock().unwrap().push(evidence.problem.reason());
        Ok(())
    }
    fn collection(&self, _: &FleetCollectionEvent) -> Result<()> {
        Ok(())
    }
    fn monitoring_gap(&self, gap: &MonitoringGap) -> Result<()> {
        self.gaps.lock().unwrap().push(gap.clone());
        Ok(())
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
    fn source_notice(&self, _: &SourceNotice) -> Result<()> {
        Ok(())
    }
    fn archive(&self, outage: Option<ArchiveOutage>) -> Result<()> {
        self.outages.lock().unwrap().push(outage.map(|outage| outage.sign_in));
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn an_archive_that_lets_nobody_in_any_more_is_told_at_once_and_the_same_outage_every_ten_minutes() {
    let health = CollectorHealth::for_assignments(&super::super::startup_tests::inventory(), "alpha").unwrap();
    let told = Told::default();
    let observed = ObservedReporter { health: &health, delegate: &told };
    let mut notice = ArchiveNotice::default();
    let refused = Some(Some("no token".to_owned()));
    for (after, now, tells) in [
        (0, None, false),
        (5, Some(None), true),
        (5, Some(None), false),
        (5, refused.clone(), true),
        (5, Some(Some("another text of the same refusal".into())), false),
        (600, refused.clone(), true),
        (5, Some(None), true),
        (5, None, true),
        (5, None, false),
    ] {
        tokio::time::advance(Duration::from_secs(after)).await;
        let outage = now.clone().map(|sign_in| ArchiveOutage { lasted: Duration::ZERO, awaited: None, sign_in });
        notice.update(&observed, outage).unwrap();
        assert_eq!(told.outages.lock().unwrap().drain(..).collect::<Vec<_>>(), Vec::from_iter(tells.then_some(now)));
    }
}

#[tokio::test(start_paused = true)]
async fn the_next_look_names_a_full_outbox_and_what_the_warehouse_lacks_in_the_health_state() {
    let root = tempfile::tempdir().unwrap();
    let admission = crate::collector::capture::test_capture_admission();
    let mut outbox = Outbox::create(admission, &root.path().join("outbox"), Default::default()).unwrap();
    outbox.recover().await.unwrap();
    let contract = || Contract::new("pipeline".into(), "alpha".into(), "file:test".into(), "a".repeat(64)).unwrap();
    let journal = |name: &str| DeliveryJournal::create(&root.path().join(name), contract()).unwrap().health_reader();
    let archive = FileObjects::at(&root.path().join("objects"));
    let sources = HealthSources {
        outbox: outbox.delivery(),
        recovery: Arc::new(ObjectRecoveryStore::create(NativeRecovery::fixture(), archive, contract()).await.unwrap()),
        backlogs: Backlogs { archive: journal("archive"), analytical: journal("analytical") },
        obstacles: Obstacles::missing("Published.Purpose"),
        store: "ADX",
    };
    let health = CollectorHealth::for_assignments(&super::super::startup_tests::inventory(), "alpha").unwrap();
    // Nobody has read its database since.
    health.initialized().unwrap();
    tokio::time::advance(Duration::from_secs(16 * 60)).await;
    let told = Told::default();
    let observed = ObservedReporter { health: &health, delegate: &told };
    let names_it = || health.readiness().unwrap().1.iter().any(|reason| reason.starts_with("outbox-full: "));
    let stop = CancellationToken::new();
    let watch = async {
        tokio::time::sleep(HEALTH_REFRESH_INTERVAL / 2).await;
        assert!(!names_it());
        assert!(outbox.refused_for_room(&OutboxProblem::CapturesFull.error()));
        let capture = culprit_model::CaptureIdentity { observation_id: "sample".into(), revision: None };
        let read = EvidenceRead { operation: "restore", connection: "orders", capture: &capture, row: None };
        outbox.unusable(read, &too_large(5, 4));
        tokio::time::sleep(HEALTH_REFRESH_INTERVAL).await;
        assert!(names_it());
        assert!(health.readiness().unwrap().1.contains(&"columns-missing: Published.Purpose\n".to_owned()));
        stop.cancel();
    };
    tokio::join!(sources.refresh(&observed, root.path(), &stop), watch).0.unwrap();
    // A previous reading must not be reused on shutdown, even if no delivery changed phase.
    health.archive_backlog(culprit_protocol::DeliveryBacklog { pending: 42, ..Default::default() }).unwrap();
    sources.stopped(&observed, root.path()).await.unwrap();
    let statuses = std::mem::take(&mut *told.statuses.lock().unwrap());
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[1]["queues"]["archive_pending"], 0);
    assert_eq!(statuses[1]["queues"]["charged_bytes"], outbox.status(1, None).await.unwrap().charged_bytes);
    assert!(statuses[1]["resources"]["outbox"]["database"].is_number());
    assert_eq!(*told.unusable.lock().unwrap(), ["oversized-item"]);
    // Whoever asks beside the collector gets the same list.
    let unread = outbox.status(1, None).await.unwrap().unread;
    let targets = unread.iter().map(|database| (database.target.as_str(), database.connection.as_str()));
    assert_eq!(targets.collect::<Vec<_>>(), [("configured-target", "different-current-alias")]);
    assert_eq!(unread, health.unread().unwrap());
    let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
    let counted = "culprit_collector_evidence_unusable_total{connection=\"orders\",reason=\"oversized-item\"} 1";
    assert!(metrics.lines().any(|line| line == counted));
}

#[tokio::test]
async fn the_first_refusal_of_a_read_reaches_the_log_as_a_monitoring_gap() {
    use culprit_model::{error::SourceRefusal, error_detail::CollectionStop};
    use culprit_protocol::{CollectionStatus, FleetWork, MonitoringGapReason};
    let health = CollectorHealth::for_assignments(&super::super::startup_tests::inventory(), "alpha").unwrap();
    let told = Told::default();
    let observed = ObservedReporter { health: &health, delegate: &told };
    let refusal = SourceRefusal::unapproved_release("MySQL 8.0", &["MySQL 8.4"]);
    let event = FleetCollectionEvent {
        target: "configured-target".into(),
        connection: "different-current-alias".into(),
        schedule: "baseline".into(),
        work: FleetWork::Capture,
        status: CollectionStatus::Incomplete(CollectionStop::SourceUnavailable),
        diagnostic: refusal.clone().into_error().diagnostic().cloned(),
        error_code: None,
        native_coverage: None,
        unavailable_sources: vec![],
        cut_lists: vec![],
        untracked_sessions: None,
        hidden_start: None,
        resting_definitions: None,
        capture: None,
        next_allowed_seconds: None,
        gap: None,
        refused_followup: None,
        followup_delay_ms: None,
        past_load: false,
        times: Default::default(),
    };
    for _ in 0..2 {
        observed.collection(&event).unwrap();
        let expected = MonitoringGap {
            target: "configured-target".into(),
            recipe_id: Some("baseline".into()),
            reason: MonitoringGapReason::Refused,
            cause: Some(refusal.message().render()),
        };
        assert_eq!(*told.gaps.lock().unwrap(), [expected]);
    }
}
