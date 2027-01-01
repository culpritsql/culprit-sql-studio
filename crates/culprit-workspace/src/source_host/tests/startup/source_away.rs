//! The only source of a collector can't be reached for ten minutes. All its reads fail then, one after the other, and that
//! says nothing about the collector itself.

use super::scripted_server::{Collector, Server};
use super::shard::{Accepted, Samples, free_address};
use super::*;
use chrono::TimeDelta;
use culprit_collector::clock;

const SHOP: &str = "shop";
/// So many polls work before that time, and more after it.
const BEFORE: i64 = 3;
const AWAY: TimeDelta = TimeDelta::minutes(10);
/// The longest time until it is asked again, and until a poll is due then.
const LONGEST_REST: Duration = Duration::from_secs(120 + 75);

#[tokio::test(start_paused = true)]
async fn a_collector_whose_only_source_was_away_for_ten_minutes_goes_on_without_a_restart() {
    let mut server = Server::new(SHOP, vec![]);
    let from = clock::now() + TimeDelta::minutes(BEFORE);
    server.away = Some((from, from + AWAY));
    let mut collector = Collector::new(vec![server]).await;
    collector.log = Samples::with_all_incomplete();
    collector.config.health_listen = free_address();

    // One process from the first poll to the last one.
    collector.polls(4 * BEFORE as usize).await;
    let failed = collector.log.ended(SHOP, |_| true) - collector.log.accepted(SHOP);
    assert!(failed > 3, "only {failed} reads failed");
    let times = collector.log.taken.lock().unwrap()[SHOP].iter().map(|(at, _)| *at).collect::<Vec<_>>();
    let gaps = times.windows(2).map(|pair| pair[1] - pair[0]).collect::<Vec<_>>();
    let (longest, away) = (*gaps.iter().max().unwrap(), AWAY.to_std().unwrap());
    assert!((away..away + LONGEST_REST).contains(&longest), "no poll for {longest:?}");
    assert_eq!(gaps.iter().filter(|gap| **gap > Samples::LONGEST_GAP).count(), 1, "{gaps:?}");

    let told = collector.told.lock().unwrap().clone();
    assert!(told.contains("HTTP/1.1 200") && !told.contains("work-broken"), "{told}");
    assert_eq!(collector.queue().await.failed_work, []);
    collector.delivers_the_rest().await;
}
