//! Requests that waited for a page in memory and had ended before anybody could ask again. A wait of a few milliseconds
//! is only recorded. A longer one opens an incident, one for each page.

use super::scripted_server::{
    CUSTOMER_TEXT, Collector, Delivered, LASTING_MS, NAMED, Owner, Row, Server, Wait, claims, parsed, roles, string,
    unknown,
};
use super::shard::free_address;
use culprit_mssql::statement_texts;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The read that asks about a page.
const PAGE_READ: &str = "mssql.focused-page-wait";
/// No waiting request of this database has a statement.
const SHOP: &str = "shop";
/// The other cases: a statement, no usable owner, and a session that goes on.
const STORE: &str = "store";
/// One request waits here, and it goes on waiting.
const KIOSK: &str = "kiosk";
const FIRST: i64 = 101;
/// Of the statement that every request of these servers runs: the part that a person may read, and the customer's own.
const ITS_STATEMENT: &str = "UPDATE orders SET card = ";
const CUSTOMER_VALUE: &str = "4111-1111";
pub(super) const PAGES: [&str; 2] = ["7:1:4144", "7:1:5152"];
/// More pages, each for a request of its own.
const OTHER_PAGES: [&str; 5] = ["7:1:6001", "7:1:6002", "7:1:6003", "7:1:6004", "7:1:6005"];
/// Long enough for an incident, and over before a follow-up asks.
pub(super) const OVER_THE_LIMIT_MS: i64 = 1_500;
/// A page is quiet for 15 minutes before its incident ends. The polls come every minute.
pub(super) const QUIET_POLLS: usize = 15;

/// Twelve requests want to change the first page and one wants to read it. For the second page it is six and two, and
/// they wait only for milliseconds.
fn short_waits() -> Vec<Wait> {
    let [first, second] = PAGES;
    let groups = [
        ("PAGELATCH_EX", first, 12, OVER_THE_LIMIT_MS),
        ("PAGELATCH_SH", first, 1, OVER_THE_LIMIT_MS),
        ("PAGELATCH_EX", second, 6, 6),
        ("PAGELATCH_SH", second, 2, 10),
    ];
    let waits = groups.into_iter().flat_map(|(kind, page, count, least)| {
        let wait = Wait { session: 0, kind, page, ms: least, has_statement: false, owner: Owner::Login };
        (0..count).map(move |index| Wait { ms: least + index % 6, ..wait.clone() })
    });
    waits.enumerate().map(|(index, wait)| Wait { session: FIRST + index as i64, ..wait }).collect()
}

/// What a delivered row says about a wait.
pub(super) struct Recorded {
    pub(super) session: String,
    kind: String,
    page: String,
    named: Option<(String, Option<String>)>,
    has_statement: bool,
}

impl Recorded {
    pub(super) fn of(row: &Row) -> Self {
        let (pages, named) = (parsed(row, "WaitResources"), parsed(row, "WaitOwners"));
        let [page] = pages.as_array().unwrap().as_slice() else { panic!("{pages}") };
        assert_eq!(page["kind"], "memory-page");
        let text = |value: &Value| value.as_str().map(str::to_owned);
        Self {
            session: string(row, "SessionId").into(),
            kind: string(row, "WaitType").into(),
            page: text(&page["native"]["id"]).unwrap(),
            named: named
                .as_array()
                .unwrap()
                .first()
                .map(|named| (text(&named["id"]).unwrap(), text(&named["generation"]))),
            has_statement: row["StatementIdentity"].is_string() && row["QueryHash"].is_string(),
        }
    }
}

/// The session that the server named is shown. Nothing says that it, or what it ran, was the cause.
pub(super) fn blames_nothing(revision: &Row) -> bool {
    let participants = parsed(revision, "Participants");
    let blames = |one: &Value| {
        let known = one["statements"].as_array().unwrap().iter().map(|statement| statement["kind"].as_str().unwrap());
        roles(one).iter().any(|role| matches!(*role, "head-blocker" | "holder" | "contributor"))
            || known.into_iter().any(|kind| matches!(kind, "supported" | "responsible"))
            || !one["narrowed"].as_array().unwrap().is_empty()
    };
    !participants.as_array().unwrap().iter().any(blames) && parsed(revision, "ResponsibleParts") == json!([])
}

/// One unbroken chain that ended, with the affected request behind every revision and nobody to blame. The collector keeps
/// a step without news to itself, so the numbers can have gaps. Each revision still names the one that a reader got before.
pub(super) fn settled<'a>(delivered: &'a Delivered, revisions: &[&Row]) -> &'a Row {
    let mut previous = Value::Null;
    let mut waited = None;
    for revision in revisions {
        assert_eq!(revision["PreviousRevision"], previous);
        previous = revision["Revision"].clone();
        let affected = delivered.affected(revision).expect("a revision names nobody");
        assert_eq!(*waited.get_or_insert(affected), affected, "the affected request changed");
        assert_eq!(string(revision, "AttributionStatus"), "unestablished");
        assert!(blames_nothing(revision), "{}", string(revision, "Participants"));
        assert!(!string(revision, "Details").contains("were not retained locally"));
    }
    assert_eq!(string(revisions.last().unwrap(), "Lifecycle"), "resolved");
    waited.unwrap()
}

/// One wait for each way in which the server can name the owner. By the second poll, the first session runs another
/// request, which waits for another page.
fn other_waits() -> Vec<Vec<Wait>> {
    let [first, second, third, fourth, fifth] = OTHER_PAGES;
    let wait = short_waits().remove(0);
    let next = Wait { session: 201, page: fifth, ms: -30_000, ..wait.clone() };
    let first = vec![
        Wait { session: 201, page: first, has_statement: true, ..wait.clone() },
        Wait { session: 202, page: second, owner: Owner::Nobody, ..wait.clone() },
        Wait { session: 203, page: third, owner: Owner::LoginUnknown, has_statement: true, ..wait.clone() },
        Wait { session: 204, page: fourth, owner: Owner::EarlierLogin, ..wait },
    ];
    vec![first, vec![next]]
}

/// What the last revision says about the session that this request waited for.
fn owner_sentence(owner: Owner, named: Option<&str>) -> String {
    let named = named.map(|login| {
        format!(
            "SQL Server named session {NAMED}, which had logged in at {login} on the server's clock, as the one this \
             request waited for. That does not show that the session caused the wait. "
        )
    });
    match owner {
        Owner::Login => named.unwrap() + "The original Activity frame at ",
        Owner::EarlierLogin => {
            named.unwrap() + "A generation-qualified reported blocking session has no matching context"
        }
        Owner::LoginUnknown => "A reported blocking session has no native generation".into(),
        Owner::Nobody => "SQL Server named no session as the holder of this page when the wait was recorded".into(),
    }
}

/// The request that opens the incident of each page: the one that had waited longest when a poll first saw the page
/// contended for so long. With it, how many polls saw that and how many requests waited at most.
fn opened_by(polls: &[Vec<Wait>]) -> BTreeMap<&'static str, (&Wait, usize, usize)> {
    let mut opened = BTreeMap::<_, (&Wait, usize, usize)>::new();
    for poll in polls {
        let mut of_page = BTreeMap::<_, Vec<&Wait>>::new();
        for wait in poll.iter().filter(|wait| !(0..1_000).contains(&wait.ms)) {
            of_page.entry(wait.page).or_default().push(wait);
        }
        for (page, waits) in of_page {
            let longest = waits.iter().max_by_key(|wait| (wait.ms, std::cmp::Reverse(wait.session))).unwrap();
            let (_, polls, most) = opened.entry(page).or_insert((longest, 0, 0));
            (*polls, *most) = (*polls + 1, waits.len().max(*most));
        }
    }
    opened
}

/// What the incident says about the polls that saw it, from the first of them to the last.
pub(super) fn seen_in(samples: usize, polls: usize, most: usize) -> String {
    format!(
        "The activity poll saw this wait in {samples} of {polls} samples. The largest number of requests that waited for \
         it at the same moment was {most}."
    )
}

#[tokio::test(start_paused = true)]
async fn a_short_page_wait_keeps_its_evidence_until_its_last_revision_is_delivered() {
    let lasting = vec![Wait { ms: 2 * LASTING_MS, ..short_waits().remove(0) }];
    let all = [(SHOP, vec![short_waits()]), (STORE, other_waits()), (KIOSK, vec![lasting; 3])];
    let all = BTreeMap::from(all);
    let servers = all.iter().map(|(database, waits)| Server::new(database, waits.clone())).collect();
    let mut collector = Collector::new(servers).await;
    collector.config.health_listen = free_address();

    // The warehouse is away, and the process stops while every incident is still open. Then the waits end.
    collector.warehouse.answers(false);
    collector.polls(1).await;
    let before = collector.delivered().await;
    let original = string(before.waits(SHOP)[0], "ObservationId").to_owned();
    let ended = |revisions: &Vec<&Row>| string(revisions.last().unwrap(), "Lifecycle") == "resolved";
    assert!(!all.keys().any(|database| before.incidents(database).values().any(ended)));
    assert!(collector.local_copies().await.contains(&original), "no incident has its last revision yet");

    collector.warehouse.answers(true);
    collector.polls(3 + QUIET_POLLS + 1).await;
    collector.delivers_the_rest().await;
    assert!(!collector.local_copies().await.contains(&original), "the local copy has to leave in the end");
    let after = collector.delivered().await;

    for (database, waits) in &all {
        let incidents = after.incidents(database);
        for (id, revisions) in before.incidents(database) {
            assert_eq!(incidents[id][..revisions.len()], revisions, "a restart changes neither the ID nor its history");
        }
        let opened = opened_by(waits);
        let expected =
            opened.values().map(|opened| ((opened.0.session.to_string(), opened.0.page.to_owned()), *opened));
        let expected = expected.collect::<BTreeMap<_, _>>();
        let mut affected = BTreeMap::new();
        for revisions in incidents.values() {
            let row = settled(&after, revisions);
            let recorded = Recorded::of(row);
            let request = (recorded.session.clone(), recorded.page.clone());
            assert!(affected.insert(request, (recorded, row, *revisions.last().unwrap())).is_none());
        }
        assert!(affected.keys().eq(expected.keys()), "one incident for each page, and none for the short waits");
        for (request, (wait, samples, most)) in expected {
            let (recorded, row, last) = affected.remove(&request).unwrap();
            assert_eq!((recorded.kind.as_str(), recorded.has_statement), (wait.kind, wait.has_statement));
            let sleeping = after.sleeping(row);
            assert!(sleeping["RequestId"].is_null(), "the named session runs nothing");
            let login = string(sleeping, "SessionGeneration");
            let named = match (wait.owner, &recorded.named) {
                (Owner::Nobody, None) => None,
                (Owner::LoginUnknown, Some((session, None))) if *session == NAMED.to_string() => None,
                (Owner::Login, Some((session, Some(named)))) if *session == NAMED.to_string() && named == login => {
                    Some(login)
                }
                (Owner::EarlierLogin, Some((session, Some(named))))
                    if *session == NAMED.to_string() && named != login =>
                {
                    Some(named.as_str())
                }
                other => panic!("{other:?}"),
            };

            let (mechanism, unknown) = (claims(last), unknown(last));
            assert!(mechanism.contains(&seen_in(samples, samples, most)), "{mechanism}");
            assert!(mechanism.contains(&owner_sentence(wait.owner, named)), "{mechanism}");
            let says = |sentence: &str| unknown.iter().any(|said| said.contains(sentence));
            // A follow-up that still reads the page says it beside what it saw. Else it's among what isn't known.
            let no_statement = "SQL Server showed no active statement";
            let without_sql = mechanism.contains(no_statement) || says(no_statement);
            assert_eq!(without_sql, !wait.has_statement, "{mechanism} {unknown:?}");
            if wait.ms >= LASTING_MS {
                assert!(mechanism.contains("The current catalog mapped the page to dbo.orders"), "{mechanism}");
                let gives_up = says("cause is unknown") || mechanism.contains("cause is unknown");
                assert!(!gives_up, "a follow-up has looked at it: {mechanism} {unknown:?}");
                continue;
            }
            let victim = string(last, "VictimSummary");
            let waited = if wait.ms < 0 { victim.split(' ').nth(3).unwrap() } else { "1.5" };
            let (session, page) = &request;
            assert_eq!(
                victim,
                format!("Session {session} waited {waited} s for page {page} in memory ({}).", wait.kind)
            );
            let names_the_table = mechanism.contains("The page belongs to index PK_orders of table dbo.orders.");
            assert!(names_the_table || *database != SHOP, "its follow-up came in time: {mechanism}");
            let has_ended = if names_the_table {
                mechanism.contains("The wait had already ended.")
            } else {
                says("The wait had ended before a follow-up could look at it, so its cause is unknown.")
            };
            assert!(has_ended, "{mechanism} {unknown:?}");
            assert_eq!(
                string(last, "DeveloperAction"),
                "There is no known cause to fix. If requests wait for this page again, compare what they run at that time."
            );
            assert_eq!(
                unknown[0],
                "What this follow-up asks about was no longer there: it had ended, or the server had dropped its record."
            );
        }
    }
    let groups = after.waits(SHOP).into_iter().fold(BTreeMap::<_, usize>::new(), |mut groups, row| {
        let recorded = Recorded::of(row);
        *groups.entry((recorded.page, recorded.kind)).or_default() += 1;
        groups
    });
    let group = |page: usize, kind: &str, count| ((PAGES[page].to_owned(), kind.to_owned()), count);
    let [change, read] = ["PAGELATCH_EX", "PAGELATCH_SH"];
    let expected = [group(0, change, 12), group(0, read, 1), group(1, change, 6), group(1, read, 2)];
    assert_eq!(groups, BTreeMap::from(expected));
    // The poll asks nobody for a statement. The question about a page does, and nothing that leaves the collector has the
    // value from it.
    let Delivered { activity, incidents, findings, runtime, waited, plans } = &after;
    let [polled, told] = [activity, incidents].map(|rows| format!("{rows:?}"));
    let the_rest = format!("{:?}", [findings, runtime, waited, plans]);
    assert!(CUSTOMER_TEXT.contains(CUSTOMER_VALUE) && CUSTOMER_TEXT.starts_with(ITS_STATEMENT));
    assert!(
        ![&polled, &told, &the_rest].iter().any(|rows| rows.contains(CUSTOMER_VALUE)),
        "a customer's value got out"
    );
    assert!(!polled.contains(ITS_STATEMENT), "nobody asked for the statement");
    assert!(told.contains(&format!("{ITS_STATEMENT}'?'")), "a person can't see what the requests ran");

    // The service's log leaves the machine by itself, and a person's monitoring reads the other two.
    let queue = serde_json::to_string(&collector.queue().await).unwrap();
    let log = collector.told.lock().unwrap().clone();
    assert!(log.contains(PAGE_READ) && log.contains("Committed"), "the log lacks the reads or the analyses: {log}");
    assert_eq!(log.matches("HTTP/1.1 ").count(), 2, "each of the two processes answers at /ready: {log}");
    assert!(![&log, &queue].iter().any(|said| said.contains(CUSTOMER_VALUE)), "a customer's value got into the log");

    // However many requests wait, one poll sends the same five statements, and one follow-up its seven. If it knows
    // whom to ask what they ran, one more brings the texts of all of them.
    let servers = collector.servers.lock().unwrap();
    let poll = |database: &str| servers[database].statements[..5].to_vec();
    assert_eq!(poll(SHOP), poll(STORE));
    for server in [&servers[SHOP], &servers[STORE]] {
        let texts = server.statements.iter().filter(|(_, asked)| *asked == statement_texts::MAX_TEXTS + 1).count();
        assert!((1..=server.page_questions).contains(&texts), "{texts}");
        assert_eq!(server.statements.len(), 5 * server.censuses + 7 * server.page_questions + texts);
    }
}
