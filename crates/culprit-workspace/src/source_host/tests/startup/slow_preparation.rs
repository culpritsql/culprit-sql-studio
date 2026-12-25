//! Before the collector asks about an incident it reads its evidence again and records what it is about to do. On a slow
//! disk that takes longer than a read may wait for its start. The question is asked all the same, and only once.

use super::scripted_server::{Collector, Owner, Server, Wait};
use super::shard::Accepted;
use super::*;
use culprit_admission::disk::slow::{self, Disk};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{CollectionStatus, HeldCaptures};
use std::sync::Mutex;
use tokio::time::Instant;

const SHOP: &str = "shop";
const STORE: &str = "store";
/// The polls after the answer, in which nobody may ask again.
const LATER_POLLS: usize = 3;
const LONGEST_RUN: Duration = Duration::from_secs(3_600);
const MS: fn(u64) -> Duration = Duration::from_millis;

/// How every poll ended, and every question.
#[derive(Default)]
struct Log {
    polls: Mutex<Vec<CollectionStatus>>,
    questions: Mutex<Vec<(CollectionStatus, Option<String>)>>,
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.schedule == "mssql.activity" {
            self.polls.lock().unwrap().push(event.status.clone());
        } else {
            let rule = event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.code_rule());
            let rule = rule.map(|rule| rule.as_str().to_owned());
            self.questions.lock().unwrap().push((event.status.clone(), rule));
        }
        Ok(())
    }
    fn outbox_full(&self, error: &culprit_model::Error, _: HeldCaptures) -> Result<()> {
        panic!("not full: {error:?}")
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        panic!("collection has to wait: {notice:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

impl Accepted for Log {
    fn accepted(&self, _: &str) -> usize {
        self.polls.lock().unwrap().iter().filter(|status| **status == CollectionStatus::Complete).count()
    }
}

#[derive(Debug)]
struct Seen {
    /// How often the server was asked about a page wait.
    asked: usize,
    /// The first time, from the poll that first saw it.
    after: Option<Duration>,
    /// The longest time between two polls of the database in the other pool.
    gap: Duration,
    polls: Vec<CollectionStatus>,
    questions: Vec<(CollectionStatus, Option<String>)>,
}

fn wait(session: i64, page: &'static str) -> Vec<Wait> {
    vec![Wait { session, kind: "PAGELATCH_EX", page, ms: 10_000, has_statement: false, owner: Owner::Login }]
}

/// What the polls of one database see one after the other, and how many questions that needs.
async fn on(disk: Disk, waits: Vec<Vec<Wait>>, needed: usize) -> Seen {
    let shop = Server::new(SHOP, waits);
    let collector = Collector::with(vec![(shop, "west"), (Server::new(STORE, vec![]), "east")], None).await;
    let log = Log::default();
    slow::becomes(disk);
    let script = async {
        let of = |database: &str, count: fn(&Server) -> usize| count(&collector.servers.lock().unwrap()[database]);
        let (began, mut seen, mut asked, mut last) = (Instant::now(), None, None, None);
        let (mut censuses, mut gap, mut until) = (0, Duration::ZERO, usize::MAX);
        while of(SHOP, |server| server.censuses) < until && began.elapsed() < LONGEST_RUN {
            tokio::time::sleep(MS(20)).await;
            let polls = of(SHOP, |server| server.censuses);
            seen = seen.or_else(|| (polls > 0).then(Instant::now));
            let questions = of(SHOP, |server| server.asked(3));
            asked = asked.or_else(|| (questions > 0).then(Instant::now));
            if questions >= needed && until == usize::MAX {
                until = polls + LATER_POLLS;
            }
            if of(STORE, |server| server.censuses) > censuses {
                censuses += 1;
                gap = gap.max(last.replace(Instant::now()).map_or(Duration::ZERO, |last: Instant| last.elapsed()));
            }
        }
        (of(SHOP, |server| server.asked(3)), asked.zip(seen).map(|(asked, seen)| asked - seen), gap)
    };
    let (asked, after, gap) = super::shard::during(&collector.runtime, &collector.config, &log, script).await;
    slow::becomes(Disk::default());
    let mut polls = log.polls.into_inner().unwrap();
    // The script ends the collector, maybe in the middle of a poll.
    polls.pop_if(|last| *last == CollectionStatus::Incomplete(CollectionStop::Cancelled));
    Seen { asked, after, gap, polls, questions: log.questions.into_inner().unwrap() }
}

/// Up to this speed the polls of other databases stay on time, and a question comes soon after its poll.
const QUICK_ENOUGH: Disk = Disk { piece: Duration::from_millis(500), write: Duration::from_millis(1_000) };
const ON_TIME: Duration = Duration::from_secs(75);

#[tokio::test(start_paused = true)]
async fn a_question_is_asked_once_however_slow_the_disk_is() {
    let mut wrong = vec![];
    let pieces = [0, 100, 300, 400, 500, 700].map(|ms| Disk { piece: MS(ms), write: Duration::ZERO });
    let writes = [100, 1_000, 2_000, 5_000].map(|ms| Disk { piece: Duration::ZERO, write: MS(ms) });
    for disk in pieces.into_iter().chain(writes) {
        let seen = on(disk, vec![wait(101, "7:1:4144"); 100], 1).await;
        let complete = |status: &CollectionStatus| *status == CollectionStatus::Complete;
        let asked_once = seen.asked == 1 && seen.questions.iter().map(|(status, _)| status).all(complete);
        let quick_enough = disk.piece <= QUICK_ENOUGH.piece && disk.write <= QUICK_ENOUGH.write;
        let on_time = seen.gap <= ON_TIME && seen.after.is_some_and(|after| after <= ON_TIME);
        if !asked_once || !seen.polls.iter().all(complete) || quick_enough && !on_time {
            wrong.push((disk.piece, disk.write, seen));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Each incident needs a preparation of its own that takes longer than a read may wait for its start.
#[tokio::test(start_paused = true)]
async fn one_incident_after_the_other_gets_its_answer_on_a_slow_disk() {
    const PAGES: [&str; 12] = [
        "7:1:4144", "7:1:4145", "7:1:4146", "7:1:4147", "7:1:4148", "7:1:4149", "7:1:4150", "7:1:4151", "7:1:4152",
        "7:1:4153", "7:1:4154", "7:1:4155",
    ];
    let waits = (101..).zip(PAGES).flat_map(|(session, page)| vec![wait(session, page); 3]).collect();
    let seen = on(Disk { piece: MS(400), write: Duration::ZERO }, waits, PAGES.len()).await;
    let complete = |status: &CollectionStatus| *status == CollectionStatus::Complete;
    assert!(seen.questions.iter().map(|(status, _)| status).all(complete), "{seen:#?}");
    assert_eq!((seen.asked, seen.questions.len()), (PAGES.len(), PAGES.len()), "{seen:#?}");
    assert!(seen.polls.iter().all(complete) && seen.gap <= ON_TIME, "{seen:#?}");
}
