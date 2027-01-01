use super::*;
use culprit_evidence::delivery::object_store::{state::ROOT_KEY, transport::ObjectRead};
use culprit_protocol::CollectionStop;
use tokio::sync::{Notify, Semaphore};

const DATABASES: usize = 6;

async fn databases() -> ReadOnlyFixture {
    let from = "2020-01-01T12:00:00Z";
    let until = "2020-01-01T12:00:01Z";
    let mut source = waits("boundary:warehouse", &"a".repeat(64), 880_020, true, true).manifest.source;
    let mut fixture = ReadOnlyFixture::capture_at(source.clone(), vec![], 880_020, from, until).await;
    for index in 1..DATABASES {
        source.target = CollectionTarget::Database(DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            &format!("orders-{index}"),
            "orders.example.test",
            1433,
            None,
        ));
        fixture = fixture.append(source.clone(), vec![], 880_020 + index as u64, from, until).await;
    }
    fixture
}

/// Let the archive open. Hold every subsequent GET until the caller chooses how to finish the read.
struct GatedArchive {
    archive: Arc<dyn ObjectReadTransport>,
    slots: Semaphore,
    started: Notify,
    release: Semaphore,
}

#[async_trait::async_trait]
impl ObjectReadTransport for GatedArchive {
    async fn get(&self, key: &str) -> culprit_model::Result<Option<ObjectRead>> {
        if key == ROOT_KEY {
            return self.archive.get(key).await;
        }
        let _slot = self.slots.acquire().await.unwrap();
        self.started.notify_one();
        let _released = self.release.acquire().await.unwrap();
        self.archive.get(key).await
    }
}

#[tokio::test(start_paused = true)]
async fn bounded_manifest_reads_share_one_budget_and_release_every_slot_on_cancel_or_timeout() {
    let fixture = databases().await;
    let request = WarehouseFleetRequest { as_of: "2020-01-01T12:05:00Z".into(), ..Default::default() };
    let budget = EvidenceService::fleet_budget();
    for stop in [None, Some(CollectionStop::Cancelled), Some(CollectionStop::TimedOut)] {
        let gate = Arc::new(GatedArchive {
            archive: fixture.transport(),
            slots: Semaphore::new(DATABASES),
            started: Notify::new(),
            release: Semaphore::new(0),
        });
        let mut reader = service(&fixture, culprit_portable_roster::builtin_roster());
        reader.replace_test_recovery(gate.clone());
        let cancellation = CancellationToken::new();
        let mut session = reader.session(budget, &cancellation).unwrap();
        let result = {
            let read = session.fleet(&request);
            tokio::pin!(read);
            tokio::select! {
                _ = gate.started.notified() => {}
                _ = &mut read => panic!("a blocked manifest cannot produce a fleet"),
            }
            assert_eq!(DATABASES - gate.slots.available_permits(), 4, "only the first group starts");
            match stop {
                None => gate.release.add_permits(1),
                Some(CollectionStop::Cancelled) => cancellation.cancel(),
                Some(_) => {} // Paused time advances to the session deadline.
            }
            read.await
        };
        assert_eq!(gate.slots.available_permits(), DATABASES);
        if let Some(reason) = stop {
            assert_eq!(result.unwrap_err().detail, Some(ErrorDetail::CollectionStopped(reason)));
            assert!(session.fleet(&request).await.is_err(), "a failed read cannot renew the allowance");
            continue;
        }
        let report = result.unwrap();
        assert_eq!(report.rows.len(), DATABASES);
        assert!(report.discovery_complete);
        let work = report.archive_work;
        let limited = EvidenceReadBudget { max_proof_bytes: work.proof_bytes - 1, ..budget };
        let error = reader.fleet(&request, limited, &cancellation).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
        // The last question is for the open incidents. The rows are read by then, so they stay.
        let limited = EvidenceReadBudget { max_queries: work.queries - 1, ..budget };
        let without_incidents = reader.fleet(&request, limited, &cancellation).await.unwrap();
        assert_eq!(without_incidents.rows.len(), DATABASES);
        assert!(without_incidents.gaps.contains(&WarehouseFleetGap::OpenIncidentsNotRead));
        assert!(!report.gaps.contains(&WarehouseFleetGap::OpenIncidentsNotRead));
    }
}
