//! Two reads that only Azure SQL Database answers, on it and on a SQL Server of the customer's own. No saved connection says
//! which one it leads to, and neither address looks like Azure's.

use super::scripted_server::{Collector, ENTERPRISE, Server};
use super::shard::{self, Accepted, schedule};
use super::*;
use culprit_model::coverage::SourceState;
use culprit_protocol::CollectionStatus;
use std::{collections::BTreeMap, sync::Mutex};

const OWN: &str = "own";
const AZURE: &str = "azure";
const DEADLOCKS: &str = "mssql.deadlock-history";
/// Somebody scheduled this one by hand.
const RESOURCES: &str = "resources";

/// How each read ended, by its database and its schedule.
#[derive(Default)]
struct Log(Mutex<BTreeMap<(String, String), Vec<FleetCollectionEvent>>>);

impl Log {
    fn of(&self, database: &str, schedule: &str) -> Vec<FleetCollectionEvent> {
        self.0.lock().unwrap().get(&(database.to_owned(), schedule.to_owned())).cloned().unwrap_or_default()
    }
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        let read = (event.target.clone(), event.schedule.clone());
        self.0.lock().unwrap().entry(read).or_default().push(event.clone());
        Ok(())
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        panic!("collection has to wait: {notice:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, entry: Result<DeliveryEntry>) -> Result<()> {
        entry.map(drop)
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        let reads = self.0.lock().unwrap();
        let of_database = reads.iter().filter(|((target, _), _)| target == database).flat_map(|(_, events)| events);
        of_database.filter(|event| event.status == CollectionStatus::Complete && event.capture.is_some()).count()
    }
}

#[tokio::test(start_paused = true)]
async fn a_read_that_the_product_doesnt_have_is_asked_once_for_each_start_of_the_server_and_is_no_problem() {
    let mut servers = [OWN, AZURE].map(|database| Server::new(database, vec![]));
    servers[0].edition = ENTERPRISE;
    servers.iter_mut().for_each(|server| server.deadlocks = Some(vec![]));
    let mut collector = Collector::new(servers.into()).await;
    let resources = ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 };
    let own = collector.config.inventory.targets.iter_mut().find(|target| target.id == OWN).unwrap();
    own.schedules.push(schedule(RESOURCES, 60, resources));
    collector.config.health_listen = shard::free_address();
    let (log, health) = (Log::default(), collector.config.health_listen);
    let minutes = async |minutes: u64| tokio::time::sleep(Duration::from_secs(60 * minutes)).await;
    let asked = |times: usize| {
        for read in [DEADLOCKS, RESOURCES] {
            let events = log.of(OWN, read);
            assert_eq!(events.len(), times, "{read}: {events:#?}");
            for event in events {
                assert_eq!(event.status, CollectionStatus::Complete, "{event:#?}");
                assert_eq!(event.native_coverage, Some(SourceState::NotApplicable), "{event:#?}");
                assert!(event.gap.is_none() && event.error_code.is_none(), "{event:#?}");
            }
        }
    };
    let script = async {
        minutes(40).await;
        asked(1);
        // Another edition or another version comes only with another start.
        collector.servers.lock().unwrap().get_mut(OWN).unwrap().started += 100;
        minutes(40).await;
        asked(2);
        (shard::metrics(health).await.unwrap(), shard::get(health, "/ready").await.unwrap())
    };
    let (metrics, ready) = shard::during(&collector.runtime, &collector.config, &log, script).await;

    let azure = log.of(AZURE, DEADLOCKS);
    assert!(azure.len() > 40, "a database of Azure is asked all the time: {}", azure.len());
    assert!(azure.iter().all(|event| event.status == CollectionStatus::Complete && event.capture.is_some()));
    let of_the_read = |name: &str| {
        let is_it = |line: &&str| line.starts_with(name) && line.contains(OWN) && line.contains(DEADLOCKS);
        metrics.lines().filter(is_it).collect::<Vec<_>>()
    };
    let [state] = of_the_read("culprit_collector_schedule_native_coverage{")[..] else { panic!("{metrics}") };
    assert!(state.contains("state=\"not-applicable\""), "{state}");
    for problem in ["refused", "stopped"] {
        assert_eq!(of_the_read(&format!("culprit_collector_schedule_{problem}{{")), [""; 0]);
    }
    for problem in ["failed", "overdue"] {
        let [line] = of_the_read(&format!("culprit_collector_schedule_{problem}{{"))[..] else { panic!("{metrics}") };
        assert!(line.ends_with(" 0"), "{line}");
    }
    assert!(ready.contains("200 OK") && !ready.contains(DEADLOCKS), "{ready}");
}
