//! A read of Query Store that runs into its time limit on a later page. Its event says where it was, the hour that was
//! read before stays readable, and the next try has the same counters and each plan once.

use super::first_hour::hour;
use super::scripted_server::{Collector, Delivered, Server, string};
use super::shard::{self, Accepted, Samples, schedule};
use super::*;
use crate::registry::mssql::telemetry_routes::query_history::closing_hour::ClosingHour;
use culprit_collector::clock;
use culprit_model::{
    error::{ReadInterval, ReadStep, StoppedRead, TimeLimit},
    plan::digest,
};
use culprit_mssql::sql_parameter::SqlParameter;
use culprit_protocol::{CollectionStatus, DiagnosisRefusal};
use std::{collections::BTreeMap, sync::Mutex};
use tokio::time::Instant;

const HISTORY: &str = "history";
/// Its first read of the hour stalls.
const FIRST: &str = "first";
/// It has the hour already when a read stalls.
const AGAIN: &str = "again";
/// Two of them fit into one page.
const PLANS: &[i64] = &[4, 5, 6];
const PAGE_ROWS: u32 = 2;

/// In seconds after the start.
const HOUR_ENDS: u64 = 180;
/// The hour is read again 15 minutes after it closed.
const READ_AGAIN: u64 = 1_000;
const TOO_LATE: u64 = 3_600;

#[derive(Default)]
struct Log {
    samples: Samples,
    history: Mutex<Vec<FleetCollectionEvent>>,
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.schedule == HISTORY {
            self.history.lock().unwrap().push(event.clone());
            return Ok(());
        }
        self.samples.collection(event)
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        self.samples.source_notice(notice)
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, _: u64) -> Result<()> {
        panic!("{connection} has a sample without a diagnosis: {refusal:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, entry: Result<DeliveryEntry>) -> Result<()> {
        entry.map(drop)
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        self.samples.accepted(database)
    }
}

impl Log {
    /// The captures of the hour, in order.
    fn reads(&self, database: &str) -> Vec<FleetCollectionEvent> {
        let events = self.history.lock().unwrap();
        events.iter().filter(|event| event.target == database && event.capture.is_some()).cloned().collect()
    }

    fn stalled(&self, database: &str) -> Option<usize> {
        self.reads(database).iter().position(|event| event.status != CollectionStatus::Complete)
    }
}

fn is_a_later_page_of_waits(sql: &str, parameters: &[SqlParameter]) -> bool {
    // The first page has no plan to go on from.
    sql.contains("total_query_wait_time_ms") && parameters.len() > 2
}

/// The plans whose text the warehouse has, by the latest row of each record.
fn plans(delivered: &Delivered, database: &str) -> Vec<String> {
    let of_database = delivered.plans.iter().filter(|row| string(row, "Database") == database);
    let latest = of_database.map(|row| (string(row, "RecordId"), row)).collect::<BTreeMap<_, _>>();
    let has_text = latest.into_values().filter(|row| string(row, "PlanPayloadState") == "available");
    let mut plans = has_text.map(|row| string(row, "NativePlanId").to_owned()).collect::<Vec<_>>();
    plans.sort();
    plans
}

#[tokio::test(start_paused = true)]
async fn a_history_read_that_stalls_on_a_later_page_says_where_and_the_next_try_counts_nothing_twice() {
    let (start, began) = (Instant::now(), clock::now());
    let after = |seconds: u64| began + chrono::TimeDelta::seconds(seconds as i64);
    let the_hour = || ClosingHour { ends: after(HOUR_ENDS), combined: began, plans: PLANS };
    let servers = [(FIRST, after(0)), (AGAIN, after(READ_AGAIN))].map(|(database, stalls_from)| {
        let mut server = Server::new(database, vec![]);
        server.hour = Some(the_hour());
        server.stalls =
            Some(Box::new(move |sql, parameters, now| now >= stalls_from && is_a_later_page_of_waits(sql, parameters)));
        (server, database)
    });
    let mut collector = Collector::with(servers.into(), None).await;
    let two_hours = 7_200;
    let mut history = schedule(
        HISTORY,
        300,
        ScheduledCollection::QueryHistory { lookback_seconds: two_hours, reconcile_seconds: two_hours },
    );
    history.budget = CollectionBudget { page_rows: PAGE_ROWS, ..CollectionBudget::default() };
    for target in &mut collector.config.inventory.targets {
        target.schedules.push(history.clone());
    }
    let log = Log::default();
    let until = async |reached: &dyn Fn() -> bool| {
        while !reached() {
            assert!(start.elapsed() < Duration::from_secs(TOO_LATE), "{:#?}", log.history.lock().unwrap());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };

    let both_stalled = || [FIRST, AGAIN].iter().all(|database| log.stalled(database).is_some());
    shard::during(&collector.runtime, &collector.config, &log, until(&both_stalled)).await;
    assert_eq!(log.stalled(FIRST), Some(0), "nothing was read before");
    assert_eq!(log.stalled(AGAIN), Some(1), "the hour was read once");
    for database in [FIRST, AGAIN] {
        let event = &log.reads(database)[log.stalled(database).unwrap()];
        assert_eq!(event.status, CollectionStatus::Incomplete(CollectionStop::TimedOut), "{database}");
        let read = event.diagnostic.as_ref().unwrap().stopped_read.as_ref().unwrap();
        let StoppedRead { step, page, stream, interval, statement, limit, refused, stop_confirmed, steps } = read;
        assert_eq!((*step, stream.as_deref(), *page), (Some(ReadStep::Page), Some("query-waits"), Some(2)));
        let ReadInterval { from, until } = interval.clone().unwrap();
        let moments = |bounds: [String; 2]| bounds.map(|at| culprit_model::parse_utc_instant(&at).unwrap());
        assert_eq!(moments([from, until]), moments(the_hour().bounds()), "exactly what the server said");
        assert_eq!((*limit, *stop_confirmed, refused), (Some(TimeLimit::Statement), true, &None));
        assert!(steps.iter().any(|time| time.step == ReadStep::Page));
        // The ID finds the statement in the read metrics and in the code. The text itself stays out.
        let servers = collector.servers.lock().unwrap();
        let later_page =
            |(sql, parameters): &&(String, usize)| sql.contains("total_query_wait_time_ms") && *parameters > 2;
        let (sql, _) = servers[database].statements.iter().find(later_page).unwrap();
        assert_eq!(statement.as_ref().unwrap().template_id, digest(sql.as_bytes()));
        let event = serde_json::to_string(event).unwrap();
        for text in ["SELECT", "sys.", "ShowPlanXML", "owned_table"] {
            assert!(!event.contains(text), "{event}");
        }
    }

    // One of them was asked again by the same process, after its server had confirmed the stop. The other one is asked
    // again after a restart.
    assert_eq!(log.reads(FIRST).last().unwrap().status, CollectionStatus::Complete);
    assert_eq!(log.stalled(AGAIN), Some(log.reads(AGAIN).len() - 1));

    let totals = (PLANS.len() as u64 * ClosingHour::EXECUTIONS, PLANS.len() as i64 * ClosingHour::WAITED_MS);
    let before = collector.delivered().await;
    assert_eq!(hour(&before, AGAIN), totals, "the read that stalled took the hour away");

    let both_read = || {
        [FIRST, AGAIN].iter().all(|database| {
            let reads = log.reads(database);
            reads.last().unwrap().status == CollectionStatus::Complete
                && reads.len() > log.stalled(database).unwrap() + 1
        })
    };
    shard::during(&collector.runtime, &collector.config, &log, async {
        until(&both_read).await;
        // The texts of new plans come after the counters.
        tokio::time::sleep(Duration::from_secs(600)).await;
    })
    .await;
    shard::everything_is_delivered(&collector.runtime, &collector.config, &log).await;
    collector.warehouse.assert_everything_arrived_once(&collector.local.recovery.committed_ranges().await.unwrap());
    let delivered = collector.delivered().await;
    for database in [FIRST, AGAIN] {
        assert_eq!(hour(&delivered, database), totals, "{database}");
        assert_eq!(plans(&delivered, database), PLANS.iter().map(i64::to_string).collect::<Vec<_>>(), "{database}");
        assert_eq!(log.reads(database).iter().filter(|event| event.status != CollectionStatus::Complete).count(), 1);
    }
}
