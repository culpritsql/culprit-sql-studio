//! The first minutes of a collector with everything that standard monitoring reads from five databases. All of it is due
//! at the start. Only the databases, the archive and the warehouse are stand-ins.

use super::shard::{self, Accepted, Archive, Reads, Warehouse};
use super::*;
use culprit_protocol::{CollectionStatus, FleetWork};
use std::{collections::BTreeMap, sync::Mutex};
use tokio::time::Instant;

const DATABASES: [(&str, &str); 5] =
    [("first", "west"), ("second", "west"), ("third", "north"), ("fourth", "east"), ("fifth", "east")];
const LENGTH: Duration = Duration::from_secs(20 * 60);
/// Every read has had its first turn by then.
const EVERYTHING_READ: Duration = Duration::from_secs(15 * 60);

#[derive(Default)]
struct Log {
    /// When each read of each database was complete.
    reads: Mutex<BTreeMap<(String, String), Vec<Instant>>>,
    captures: AtomicUsize,
    unexpected: Mutex<Vec<String>>,
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.status != CollectionStatus::Complete {
            let (status, reason) = (&event.status, &event.diagnostic);
            self.unexpected
                .lock()
                .unwrap()
                .push(format!("{} of {}: {status:?} {reason:?}", event.schedule, event.target));
            return Ok(());
        }
        self.captures.fetch_add(usize::from(event.work == FleetWork::Capture), Ordering::SeqCst);
        let read = (event.target.clone(), event.schedule.clone());
        self.reads.lock().unwrap().entry(read).or_default().push(Instant::now());
        Ok(())
    }
    fn outbox_full(&self, error: &culprit_model::Error, _: culprit_protocol::HeldCaptures) -> Result<()> {
        panic!("a read has to wait for room: {error:?}")
    }
    fn outbox_unconfirmed(&self, captures: u32) -> Result<()> {
        panic!("{captures} captures need an operator")
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        panic!("collection has to wait: {notice:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        result.map(|_| ())
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        self.reads
            .lock()
            .unwrap()
            .iter()
            .filter(|((target, _), _)| target == database)
            .map(|(_, times)| times.len())
            .sum()
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "takes several minutes"]
async fn everything_that_is_due_at_the_start_is_read_archived_and_delivered() {
    let (root, clock) = (tempfile::tempdir().unwrap(), std::time::Instant::now());
    let schedules = super::super::monitoring::standard_schedules(&DATABASES.map(|(_, pool)| pool));
    let mut config = shard::config(root.path(), &DATABASES, &schedules);
    config.health_listen = shard::free_address();
    let (archive, warehouse, reads) = (Archive::default(), Warehouse::at(root.path()), Reads::recorded());
    let runtime = shard::runtime(&archive, move |database, request| reads.answer(database, request));
    let runtime = runtime.with_sink(warehouse.sink());
    runtime.initialize(&config).await.unwrap();

    let (log, start) = (Log::default(), Instant::now());
    let script = async {
        tokio::time::sleep(LENGTH).await;
        assert_eq!(log.unexpected.lock().unwrap()[..], [""; 0]);
        shard::metrics(config.health_listen).await.unwrap()
    };
    let metrics = shard::during(&runtime, &config, &log, script).await;
    let reads = log.reads.lock().unwrap().clone();
    let first = reads.iter().map(|(read, times)| (times[0] - start, read)).max().unwrap();
    let captures = log.captures.load(Ordering::SeqCst);
    println!("{captures} captures, the last first read is {first:?}, {} s", clock.elapsed().as_secs());
    assert_eq!(reads.len(), DATABASES.len() * schedules.len());
    assert!(first.0 <= EVERYTHING_READ, "{first:?}");
    for ((database, read), times) in &reads {
        if ["mssql.activity", "mssql.deadlock-history"].contains(&read.as_str()) {
            let gap = times.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap();
            assert!(gap <= Duration::from_secs(90), "{gap:?} between two of {read} in {database}");
        }
    }
    let overdue = metrics.lines().filter(|line| line.starts_with("culprit_collector_schedule_overdue{"));
    let (late, on_time) = overdue.partition::<Vec<_>, _>(|line| line.ends_with(" 1"));
    assert_eq!((late, on_time.len()), (vec![], reads.len()));

    shard::everything_is_delivered(&runtime, &config, &log).await;
    assert!(archive.commits() as usize >= captures);
}
