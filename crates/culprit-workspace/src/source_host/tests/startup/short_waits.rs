//! Requests that waited a few milliseconds for a page in memory and had ended before anybody could ask again.

use super::scripted_server::{
    CUSTOMER_TEXT, Collector, Delivered, LASTING_MS, NAMED, Owner, Row, Server, Wait, parsed, string,
};
use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// No waiting request of this database has a statement.
const SHOP: &str = "shop";
/// The other cases: a statement, no usable owner, and a session that goes on.
const STORE: &str = "store";
/// One request waits here, and it goes on waiting.
const KIOSK: &str = "kiosk";
const FIRST: i64 = 101;
pub(super) const PAGES: [&str; 2] = ["7:1:4144", "7:1:5152"];

/// Twelve requests want to change the first page and one wants to read it. For the second page it is six and two.
fn short_waits() -> Vec<Wait> {
    let [first, second] = PAGES;
    let groups = [
        ("PAGELATCH_EX", first, 12, 106),
        ("PAGELATCH_SH", first, 1, 111),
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

/// One unbroken chain that ended, with the affected request behind every revision and nobody to blame.
pub(super) fn settled<'a>(delivered: &'a Delivered, revisions: &[&Row]) -> &'a Row {
    let mut previous = Value::Null;
    let mut waited = None;
    for (index, revision) in revisions.iter().enumerate() {
        assert_eq!(string(revision, "Revision"), (index + 1).to_string());
        assert_eq!(revision["PreviousRevision"], previous);
        previous = revision["Revision"].clone();
        let affected = delivered.affected(revision).expect("a revision names nobody");
        assert_eq!(*waited.get_or_insert(affected), affected, "the affected request changed");
        assert_eq!(string(revision, "AttributionStatus"), "unestablished");
        assert_eq!((parsed(revision, "CulpritQueries"), parsed(revision, "CandidateQueries")), (json!([]), json!([])));
        assert!(!string(revision, "Details").contains("were not retained locally"));
    }
    assert_eq!(string(revisions.last().unwrap(), "Lifecycle"), "resolved");
    waited.unwrap()
}

/// One wait for each way in which the server can name the owner. By the second poll, the first session runs another
/// request, which waits for another page.
fn other_waits() -> Vec<Vec<Wait>> {
    let wait = Wait { ms: 7, ..short_waits().remove(0) };
    let next = Wait { session: 201, page: PAGES[1], ms: -30_000, ..wait.clone() };
    let first = vec![
        Wait { session: 201, has_statement: true, ..wait.clone() },
        Wait { session: 202, owner: Owner::Nobody, ..wait.clone() },
        Wait { session: 203, owner: Owner::LoginUnknown, has_statement: true, ..wait.clone() },
        Wait { session: 204, owner: Owner::EarlierLogin, ..wait },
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

#[tokio::test(start_paused = true)]
async fn a_short_page_wait_keeps_its_evidence_until_its_last_revision_is_delivered() {
    let lasting = vec![Wait { ms: 2 * LASTING_MS, ..short_waits().remove(0) }];
    let all = [(SHOP, vec![short_waits()]), (STORE, other_waits()), (KIOSK, vec![lasting; 3])];
    let all = BTreeMap::from(all);
    let servers = all.iter().map(|(database, waits)| Server::new(database, waits.clone())).collect();
    let collector = Collector::new(servers).await;

    // The warehouse is away, and the process stops while every incident is still open. Then the waits end.
    collector.warehouse.answers(false);
    collector.polls(1).await;
    let before = collector.delivered().await;
    let original = string(before.waits(SHOP)[0], "ObservationId").to_owned();
    let ended = |revisions: &Vec<&Row>| string(revisions.last().unwrap(), "Lifecycle") == "resolved";
    assert!(!all.keys().any(|database| before.incidents(database).values().any(ended)));
    assert!(collector.local_copies().await.contains(&original), "no incident has its last revision yet");

    collector.warehouse.answers(true);
    collector.polls(4).await;
    collector.delivers_the_rest().await;
    assert!(!collector.local_copies().await.contains(&original), "the local copy has to leave in the end");
    let after = collector.delivered().await;

    for (database, waits) in &all {
        let incidents = after.incidents(database);
        for (id, revisions) in before.incidents(database) {
            assert_eq!(incidents[id][..revisions.len()], revisions, "a restart changes neither the ID nor its history");
        }
        let expected = waits.iter().flatten().map(|wait| ((wait.session.to_string(), wait.page.to_owned()), wait));
        let expected = expected.collect::<BTreeMap<_, _>>();
        let mut affected = BTreeMap::new();
        for revisions in incidents.values() {
            let row = settled(&after, revisions);
            let recorded = Recorded::of(row);
            let request = (recorded.session.clone(), recorded.page.clone());
            assert!(affected.insert(request, (recorded, row, *revisions.last().unwrap())).is_none());
        }
        assert!(affected.keys().eq(expected.keys()), "one incident for each request");
        for (request, wait) in expected {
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

            let mechanism = string(last, "Mechanism");
            assert!(mechanism.contains(&owner_sentence(wait.owner, named)), "{mechanism}");
            assert_eq!(mechanism.contains("SQL Server showed no active statement"), !wait.has_statement, "{mechanism}");
            if wait.ms >= LASTING_MS {
                assert!(mechanism.contains("The current catalog mapped the page to dbo.orders"), "{mechanism}");
                assert!(!mechanism.contains("cause is unknown"), "a follow-up has looked at it: {mechanism}");
                continue;
            }
            let victim = string(last, "VictimSummary");
            let waited = format!("{} ms", wait.ms);
            let waited = if wait.ms < 0 { victim.split(' ').nth(3).unwrap().to_owned() + " s" } else { waited };
            let (session, page) = &request;
            assert_eq!(victim, format!("Session {session} waited {waited} for page {page} in memory ({}).", wait.kind));
            let unknown = "The wait had ended before a follow-up could look at it, so its cause is unknown.";
            assert!(mechanism.ends_with(unknown), "{mechanism}");
            assert_eq!(
                string(last, "DeveloperAction"),
                "There is no known cause to fix. If requests wait for this page again, compare what they run at that time."
            );
            let reasons = &parsed(last, "Details")["entry"]["reasons"];
            assert_eq!(
                reasons[0],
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
    let everything = format!("{:?}", (&after.activity, &after.incidents));
    for words in ["UPDATE orders", "4111-1111"] {
        assert!(CUSTOMER_TEXT.contains(words) && !everything.contains(words), "nobody asked for the statement");
    }

    // However many requests wait, one poll sends the same four statements, and one follow-up its five.
    let servers = collector.servers.lock().unwrap();
    let poll = |database: &str| servers[database].statements[..4].to_vec();
    assert_eq!(poll(SHOP), poll(STORE));
    for server in [&servers[SHOP], &servers[STORE]] {
        assert_eq!(server.statements.len(), 4 * server.asked(2) + 5 * server.asked(3));
    }
}
