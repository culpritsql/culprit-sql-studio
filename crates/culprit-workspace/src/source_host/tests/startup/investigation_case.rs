//! One investigation from the poll that starts it to what a person reads about it, through a whole collector.
//!
//! A case names what the polls show, what the server answers to each read, and what has to be there in the end. It
//! always runs beside two other incidents that nobody may hold up: another long-running request in the same database,
//! and a page wait in another pool.

use super::scripted_server::{
    AZURE, Collector, Delivered, Owner, Reply, Right, Row, SLOW_MS, SOON_SLOW_MS, Script, Server, Wait, parsed, roles,
    string,
};
use chrono::{DateTime, Utc};
use culprit_mssql::activity::reads::held::current_request_work_fixture as current_work;
use culprit_mssql::row::{NativeRow, Val, replace};
use culprit_mssql::sql_parameter::SqlParameter;
use serde_json::Value;
use std::collections::BTreeMap;

const SHOP: &str = "shop";
const STORE: &str = "store";
/// The request beside the case. It waits for another server, so only the general question fits it.
pub(super) const NEIGHBOR: i64 = 61;
/// The question that every long-running request gets.
pub(super) const GENERAL: &str = "mssql.current-request-work";
/// What the collector asks about the request that waits for a page beside each case.
const PAGE: &str = "mssql.focused-page-wait";
const PAGE_WRITERS: &str = "mssql.focused-page-wait-writers";
pub(super) const GENERAL_ANSWER: &str = "SQL Server reported these counters for the request so far.";
/// The page wait is asked about at the first poll, and is a long-running request by the second one.
pub(super) const POLLS: usize = 3;
/// Which of two equal incidents is asked about first isn't fixed, and a restart takes time. So the last question can come
/// after the third poll. One that hasn't come by this poll is missing.
const MOST_POLLS: usize = 6;
/// Two for the source, one for who is there, one for their details and one more for the source. Outside Azure SQL Database both ends of a read
/// ask three times: which server it is, when it started, and which database.
fn statements_of_a_poll(edition: i64) -> usize {
    if edition == AZURE { 5 } else { 8 }
}

pub(super) struct Case {
    pub(super) edition: i64,
    /// What each poll shows beside the neighbors.
    pub(super) trigger: Wait,
    /// The first poll that doesn't find it any more. None if it goes on.
    pub(super) ends_after: Option<usize>,
    /// The answers to every question but the general one.
    pub(super) scripts: Vec<Script>,
    /// What the cache holds for the statement of the trigger. None if its plan is gone.
    pub(super) plan: Option<NativeRow>,
    pub(super) lacks: Option<Right>,
    /// The collector's log names this right once, because the server refused a read.
    pub(super) names_right: Option<&'static str>,
    /// The collector stops when it has the answer to this question, and starts again.
    pub(super) stops_after: Option<&'static str>,
    /// Every read beside the polls, by its recipe. Which of two equal incidents comes first isn't fixed.
    pub(super) asked: Vec<&'static str>,
    /// The statements of all these reads together.
    pub(super) statements: usize,
    pub(super) told: Vec<Told>,
}

/// What one incident says. Another incident in the same database fails the case.
pub(super) struct Told {
    /// How its title begins.
    pub(super) title: &'static str,
    /// The session that it is about.
    pub(super) session: i64,
    /// What its last revision says.
    pub(super) says: Vec<&'static str>,
    /// What an earlier revision said about one question.
    pub(super) said: Vec<&'static str>,
}

pub(super) fn columns(row: &NativeRow) -> Vec<(&str, Val)> {
    row.columns().map(|(name, value)| (name, value.clone())).collect()
}

/// The counters of a request that is still running its statement, with the session that was asked for. `None` if the last
/// poll didn't show it, or if the server was started again since.
pub(super) fn running(server: &Server, parameters: &[SqlParameter], now: DateTime<Utc>) -> Option<(i64, NativeRow)> {
    let [SqlParameter::Text(selected)] = parameters else { panic!("{parameters:?}") };
    let session = selected.split("session=\"").nth(1).unwrap().split('"').next().unwrap().parse().unwrap();
    let request = server.found(session, now).or_else(|| server.of_the_chain(session, now))?;
    let mut point =
        columns(&current_work::point("")).into_iter().map(|(name, value)| (name.to_owned(), value)).collect::<Vec<_>>();
    for (checked, own) in [
        ("checked_session_id", "session_id"),
        ("checked_session_generation", "session_generation"),
        ("checked_request_id", "request_id"),
        ("checked_request_generation", "request_generation"),
        ("checked_sql_handle", "sql_handle"),
        ("checked_query_hash", "query_hash"),
        ("checked_wait_type", "wait_type"),
        ("work_elapsed_ms", "elapsed_ms"),
    ] {
        let value = columns(&request).into_iter().find(|(name, _)| *name == own).unwrap().1;
        point.iter_mut().find(|(name, _)| name == checked).unwrap().1 = value;
    }
    let point = point.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>();
    Some((session, NativeRow::of(&point)))
}

/// The server answers with one row in any case, and here there is no request in it.
fn gone() -> NativeRow {
    replace(
        &current_work::point(""),
        &["checked_session_id", "checked_request_id", "work_database_id"].map(|id| (id, Val::Null)),
    )
}

/// This and the profile start with the same statement. The profile also asks which counters the server has.
pub(super) fn after_the_counters_of_requests(before: &str) -> bool {
    before.contains("AS request_page_server_read_capability")
}

pub(super) fn general(server: &Server, parameters: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let Some((session, point)) = running(server, parameters, now) else { return vec![Ok(vec![gone()])] };
    match server.plans.get(&session) {
        Some(plan) => {
            let text = || Ok(vec![current_work::text_only(plan)]);
            vec![Ok(vec![point.clone()]), text(), text(), Ok(vec![point]), Ok(current_work::runs_in(plan))]
        }
        None => vec![Ok(vec![point.clone()]), Ok(vec![]), Ok(vec![point])],
    }
}

/// What a person reads about one incident in the warehouse, on the command line and in the app.
fn read(revision: &Row) -> String {
    let texts = ["Title", "Headline", "VictimSummary", "DeveloperAction"].map(|name| revision[name].as_str());
    let reasons = parsed(revision, "Details")["entry"]["reasons"].clone();
    let reasons = reasons.as_array().unwrap().iter().map(|reason| reason.as_str().unwrap().to_owned());
    let who =
        ["Claims", "Participants", "WaitEdges", "SharedWaits", "ResponsibleParts"].map(|name| string(revision, name));
    let told = texts.into_iter().flatten().chain(who).map(str::to_owned);
    told.chain(reasons).collect::<Vec<_>>().join("\n")
}

/// All revisions of each incident from the last one to the first, with the session that it is about.
fn incidents<'a>(delivered: &'a Delivered, database: &str) -> Vec<(i64, Vec<&'a Row>)> {
    let mut incidents = BTreeMap::<&str, Vec<&Row>>::new();
    for row in delivered.incidents.iter().filter(|row| string(row, "ConnectionAlias") == database) {
        incidents.entry(string(row, "EpisodeId")).or_default().push(row);
    }
    let session = |row: &Row| {
        let participants = parsed(row, "Participants");
        let affected = |one: &&Value| roles(one).contains(&"affected");
        let affected: Vec<_> = participants.as_array().unwrap().iter().filter(affected).collect();
        let [affected] = affected[..] else { panic!("{participants}") };
        affected["actor"]["data"]["session"]["id"].as_str().unwrap().parse().unwrap()
    };
    let last_first = |mut rows: Vec<&'a Row>| {
        rows.sort_by_key(|row| std::cmp::Reverse(string(row, "Revision").parse::<u32>().unwrap()));
        (session(rows[0]), rows)
    };
    incidents.into_values().map(last_first).collect()
}

/// What a person reads about each incident of a database in the end.
pub(super) fn last_revisions(delivered: &Delivered, database: &str) -> Vec<String> {
    incidents(delivered, database).into_iter().map(|(_, rows)| read(rows[0])).collect()
}

impl Case {
    /// Runs it, checks everything that it names, and returns when each question was asked.
    pub(super) async fn holds(self) -> Vec<(&'static str, DateTime<Utc>)> {
        let neighbor =
            Wait { session: NEIGHBOR, kind: "OLEDB", page: "", ms: SLOW_MS, has_statement: true, owner: Owner::Nobody };
        // It becomes a long-running request too, so it also gets the general question.
        let page_wait =
            Wait { session: 101, kind: "PAGELATCH_EX", page: "7:1:4144", ms: SOON_SLOW_MS, ..neighbor.clone() };
        let lasts = self.ends_after.unwrap_or(MOST_POLLS);
        let session = self.trigger.session;
        let mut shop = Server::new(SHOP, vec![vec![self.trigger, neighbor.clone()]; lasts]);
        shop.waits.resize(MOST_POLLS, vec![neighbor]);
        (shop.edition, shop.scripts, shop.lacks) = (self.edition, self.scripts, self.lacks);
        shop.plans.extend(self.plan.map(|plan| (session, plan)));
        let mut store = Server::new(STORE, vec![vec![page_wait]; MOST_POLLS]);
        for server in [&mut shop, &mut store] {
            let asks =
                |before: &str, sql: &str| sql.contains("work_elapsed_ms") && !after_the_counters_of_requests(before);
            server.scripts.push(Script { recipe: GENERAL, asks, answers: general });
        }
        let collector = Collector::with(vec![(shop, "west"), (store, "east")], None).await;
        *collector.log.missing_rights.lock().unwrap() = self.names_right.map(|_| vec![]);
        if let Some(recipe) = self.stops_after {
            collector.has_answer(SHOP, recipe).await;
        }
        let answers: [(&str, &[&str]); 2] = [(SHOP, &self.asked), (STORE, &[PAGE, PAGE_WRITERS, GENERAL])];
        collector.polls_and_answers(POLLS, &answers, MOST_POLLS).await;
        collector.delivers_the_rest().await;
        collector.archived_copies().await;

        let named = collector.log.missing_rights.lock().unwrap().clone().unwrap_or_default();
        assert_eq!(named.len(), usize::from(self.names_right.is_some()), "{named:?}");
        assert!(named.iter().zip(self.names_right).all(|(one, right)| one.says.contains(right)), "{named:?}");
        assert!(named.iter().all(|one| one.known.is_some()), "{named:?}");
        let delivered = collector.delivered().await;
        let servers = collector.servers.lock().unwrap();
        let shop = &servers[SHOP];
        let mut about = incidents(&delivered, SHOP);
        let titles = about.iter().map(|(session, rows)| (*session, string(rows[0], "Title"))).collect::<Vec<_>>();
        for Told { title, session, says, said } in self.told {
            let fits =
                |(about, rows): &(i64, Vec<&Row>)| *about == session && string(rows[0], "Title").starts_with(title);
            let position = about.iter().position(fits).unwrap_or_else(|| panic!("nothing about {title}: {titles:?}"));
            let texts = about.remove(position).1.into_iter().map(read).collect::<Vec<_>>();
            for sentence in says {
                assert!(texts[0].contains(sentence), "{title} of {session} doesn't say {sentence:?}:\n{}", texts[0]);
            }
            for sentence in said {
                assert!(texts.iter().any(|text| text.contains(sentence)), "{title} of {session}: {sentence:?}");
            }
        }
        let others = about.iter().map(|(session, rows)| (session, string(rows[0], "Title"))).collect::<Vec<_>>();
        assert!(others.is_empty(), "{others:?}");
        let beside = incidents(&delivered, STORE).into_iter().map(|(_, rows)| read(rows[0])).collect::<Vec<_>>();
        // The request that waits wants to write to the page too, so it is one of those who may add to the wait.
        let told = [
            "The current catalog mapped the page to dbo.orders",
            "The same original request had a selected native plan with a write operator for the mapped object or index. This \
             is a candidate contributor, not proof that it held this page’s latch.",
            "INSERT INTO dbo.orders(id) VALUES (?)",
            GENERAL_ANSWER,
        ];
        for sentence in told {
            assert!(beside.iter().any(|text| text.contains(sentence)), "nobody reads {sentence:?}: {beside:#?}");
        }

        let sorted = |mut recipes: Vec<&'static str>| {
            recipes.sort_unstable();
            recipes
        };
        let asked = shop.investigated.iter().map(|(recipe, _)| *recipe).collect();
        assert_eq!(sorted(asked), sorted(self.asked));
        let polled = shop.censuses * statements_of_a_poll(self.edition);
        assert_eq!(shop.statements.len() - polled, self.statements, "in {} polls", shop.censuses);
        shop.investigated.clone()
    }
}
