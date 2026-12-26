//! Before the collector asks about an incident it reads its evidence again and records what it is about to do. On a slow
//! disk that takes longer than a read may wait for its start. The question is asked all the same, and only once. The same
//! is true if only the archive has the evidence, and the archive is away. After a lost disk it isn't asked at all.

use super::scripted_server::{Collector, Owner, Server, Wait, parsed, string};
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
    /// The name of every question that has ended.
    asked: Mutex<Vec<String>>,
    questions: Mutex<Vec<(CollectionStatus, Option<String>)>>,
}

impl Log {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.schedule == "mssql.activity" {
            self.polls.lock().unwrap().push(event.status.clone());
        } else {
            self.asked.lock().unwrap().push(event.schedule.clone());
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
        println!(
            "{:?} a piece, {:?} a write: asked after {:?}, gap {:?}",
            disk.piece, disk.write, seen.after, seen.gap
        );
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

/// How long the archive is away. The case of a page is over once the polls saw nobody wait for it for fifteen minutes, so
/// the answer has to come before that.
const AWAY: Duration = Duration::from_secs(300);
/// Nobody asks a silent archive again before six minutes are over.
const ASKED_AGAIN: Duration = Duration::from_secs(420);
const PAGE: &str = "7:1:4144";

/// The first process ends right after its first polls, before it asks about the page wait that one of them saw. Then
/// everything reaches the archive, and the request goes on without the page.
async fn stopped_before_its_question() -> (Collector, Log) {
    let shop = Server::new(SHOP, vec![wait(101, PAGE); 100]);
    let collector = Collector::with(vec![(shop, "west"), (Server::new(STORE, vec![]), "east")], None).await;
    let log = Log::default();
    let polled_once = async {
        while log.polls.lock().unwrap().len() < 2 {
            tokio::time::sleep(MS(20)).await;
        }
    };
    // A question that is already in the queue would keep its original on the disk.
    slow::becomes(Disk { piece: MS(100), write: Duration::ZERO });
    super::shard::during(&collector.runtime, &collector.config, &log, polled_once).await;
    slow::becomes(Disk::default());
    collector.delivers_the_rest().await;
    assert_eq!(log.asked(), [""; 0], "the first process has asked already");
    assert!(!collector.delivered().await.incidents(SHOP).is_empty(), "the archive has nothing to ask about");
    let polls = polled(&collector, SHOP);
    for later in collector.servers.lock().unwrap().get_mut(SHOP).unwrap().waits.iter_mut().skip(polls).flatten() {
        *later = Wait { kind: "SOS_SCHEDULER_YIELD", page: "", owner: Owner::Nobody, ..later.clone() };
    }
    (collector, log)
}

fn polled(collector: &Collector, database: &str) -> usize {
    collector.servers.lock().unwrap()[database].censuses
}

/// The queue needed room, so only the archive still has what the question is about. The disk is still there, and it
/// proves which connection recorded that.
#[tokio::test(start_paused = true)]
async fn a_question_waits_for_a_silent_archive_and_no_poll_waits_with_it() {
    let (mut collector, log) = stopped_before_its_question().await;
    let original = string(collector.delivered().await.waits(SHOP)[0], "ObservationId").to_owned();
    assert!(collector.local_copies().await.contains(&original), "the incident is still open");
    // A smaller queue lets the originals of open incidents go.
    collector.config.limits.max_captures -= 1;
    collector.delivers_the_rest().await;
    assert!(!collector.local_copies().await.contains(&original), "it is still on the disk");

    let polled = |database: &str| polled(&collector, database);
    let polls = [polled(SHOP), polled(STORE)];
    let script = async {
        while [polled(SHOP), polled(STORE)] == polls {
            tokio::time::sleep(MS(20)).await;
        }
        collector.archive.answers(false);
        let gone = Instant::now();
        let mut seen = [SHOP, STORE].map(|database| (database, polled(database), Instant::now(), Duration::ZERO));
        let (mut back, mut answered, mut until) = (None, None, usize::MAX);
        while polled(SHOP) < until && gone.elapsed() < AWAY * 4 {
            tokio::time::sleep(MS(20)).await;
            for (database, known, last, gap) in &mut seen {
                if polled(database) > *known {
                    *gap = last.elapsed().max(*gap);
                    (*known, *last) = (polled(database), Instant::now());
                }
            }
            if back.is_none() && gone.elapsed() >= AWAY {
                assert_eq!(log.asked(), [""; 0], "it doesn't need the archive, so this proves nothing");
                collector.archive.answers(true);
                back = Some(Instant::now());
            }
            if answered.is_none() && !log.asked().is_empty() {
                answered = back.map(|back| back.elapsed());
                until = polled(SHOP) + LATER_POLLS;
            }
        }
        (answered, seen.map(|(database, _, last, gap)| (database, gap.max(last.elapsed()))))
    };
    let (answered, gaps) = super::shard::during(&collector.runtime, &collector.config, &log, script).await;
    println!("asked {answered:?} after the archive was back, longest gaps {gaps:?}");
    assert!(gaps.iter().all(|(_, gap)| *gap <= ON_TIME), "{gaps:?}");
    assert!(answered.is_some_and(|after| after <= ASKED_AGAIN), "asked after {answered:?}");
    assert_eq!(log.asked(), ["mssql.focused-page-wait"]);
    let questions = log.questions.lock().unwrap();
    assert!(questions.iter().all(|(status, _)| *status == CollectionStatus::Complete), "{questions:?}");
}

/// The archive has the original, but not which connection recorded it. So nobody may ask the server about it. The incident
/// says that once, and nobody tries again until a poll sees the wait itself.
#[tokio::test(start_paused = true)]
async fn after_a_lost_disk_a_question_is_asked_once_a_poll_sees_the_wait_again() {
    const POLLS_WITHOUT: usize = 8;
    let (collector, log) = stopped_before_its_question().await;
    std::fs::remove_dir_all(&collector.config.state).unwrap();
    let polled = || polled(&collector, SHOP);
    let again = polled() + POLLS_WITHOUT;
    let script = async {
        while polled() < again {
            tokio::time::sleep(MS(20)).await;
        }
        assert_eq!(log.asked(), [""; 0], "somebody tried without the proof");
        for later in collector.servers.lock().unwrap().get_mut(SHOP).unwrap().waits.iter_mut().skip(again) {
            *later = wait(101, PAGE);
        }
        let changed = Instant::now();
        while log.asked().is_empty() && changed.elapsed() < LONGEST_RUN {
            tokio::time::sleep(MS(20)).await;
        }
        let asked = changed.elapsed();
        let until = polled() + LATER_POLLS;
        while polled() < until {
            tokio::time::sleep(MS(20)).await;
        }
        asked
    };
    let asked = super::shard::during(&collector.runtime, &collector.config, &log, script).await;
    println!("asked {asked:?} after the wait was back");
    // The next poll comes within its period, and the question right after it.
    assert!(asked <= ON_TIME, "{asked:?}");
    assert_eq!(log.asked(), ["mssql.focused-page-wait"]);
    let answers = log.questions.lock().unwrap().clone();
    assert!(answers.iter().all(|(status, _)| *status == CollectionStatus::Complete), "{answers:?}");

    collector.delivers_the_rest().await;
    let delivered = collector.delivered().await;
    let incidents = delivered.incidents(SHOP);
    let [(_, revisions)] = &incidents.iter().collect::<Vec<_>>()[..] else { panic!("one page, {incidents:#?}") };
    let entries = revisions.iter().map(|row| parsed(row, "Details")["entry"].clone()).collect::<Vec<_>>();
    let says = entries.iter().map(|entry| entry["issue"]["kind"].as_str().unwrap_or_default()).collect::<Vec<_>>();
    println!("{says:?}, {:?}", entries.iter().map(|entry| &entry["analysis"]).collect::<Vec<_>>());
    let unproven = says.iter().filter(|kind| **kind == "connection-unproven").count();
    // Each poll may write one revision, and the search for the question one in all.
    assert!((1..=POLLS_WITHOUT).contains(&unproven), "{says:?}");
    let first = says.iter().position(|kind| *kind == "connection-unproven").unwrap();
    assert!(
        says[first..first + unproven].iter().all(|kind| *kind == "connection-unproven"),
        "it was taken back: {says:?}"
    );
    // The page's own question has its answer. What the request would write can't be asked, because it has no statement.
    assert_eq!(*says.last().unwrap(), "evidence-unavailable", "{says:?}");
}
