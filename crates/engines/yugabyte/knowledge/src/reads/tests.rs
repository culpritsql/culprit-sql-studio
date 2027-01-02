//! Every read of the table runs against servers that answer by the text of a statement. So its declaration, what it asks and
//! its recordings have to agree on that text.
use super::*;
use crate::{
    activity::local,
    docdb::{NodeId, clock_sql},
    family::{
        activity::ActivityRow, activity_point::BackendPoint, rights, scripted::row, session::statement_limit_sql,
    },
    node_work::{
        NodeWorkRequest,
        tests::{killed, slow_storage},
    },
    probe::{AshRequests, decode_probe, identity_sql, instruments_sql, probe_sql},
    reads::{
        approval::Approval,
        operational::{OperationalCapture, SilentNodes},
        paged::{PageCapture, Pages},
        recorded::{BACKEND, NODE, NOW, REQUEST, of_server, probe},
        servers::{NEWEST, admit},
    },
};
use culprit_model::{
    DatabaseIdentity, Error, ErrorCode, SourceFailure, UtcInstant,
    error::{DatabaseCode, DatabaseFailure, SourceRefusal},
    releases::Release,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionTarget, QueryAllowance, SnapshotScope, SourcePartition,
    declared_reads::test_support::Promises,
    query_definitions::seen::{SeenStatement, SeenStatements},
    request_work::RequestOrigin,
    text_query::{ArrayParameter, NoticeRead, QueryRead, Row, SESSION_SETUP_QUERIES, TimedQuery},
};
use std::collections::BTreeSet;

mod measured_cost;
mod operational;
mod trial;

const HOST: &str = "fixture.invalid";
const PORT: u16 = 5433;

struct Session {
    version: Option<String>,
    answers: Answers,
    /// The node warns with its answer to a statement with this text.
    warns_at: Option<&'static str>,
    /// The clock of the server after all nodes have said how full they are.
    answered_at: &'static str,
    sent: Vec<String>,
    /// The time that a statement got, if it was less than the budget gives, in the order of `sent`.
    shortened: Vec<Option<std::time::Duration>>,
    most: Option<std::time::Duration>,
    /// The limit that the server itself has got after the setup of the session.
    server_limit: Option<std::time::Duration>,
    /// When the server can say at the latest that it has ended a statement, if that's later than its limit. Also for each
    /// statement, in the order of `sent`.
    answers_after: std::time::Duration,
    answered_after: Vec<std::time::Duration>,
    /// A statement with one of these texts runs out of time.
    late: Vec<&'static str>,
    connection: Option<u64>,
    allowance: QueryAllowance,
    /// How many statements one capture had at most.
    most_sent: u32,
    begun_at: usize,
}

/// What a read may still send after the driver has set up its session.
fn allowed(budget: &CollectionBudget) -> u32 {
    budget.max_queries - SESSION_SETUP_QUERIES
}

#[async_trait::async_trait]
impl QueryRead for Session {
    fn connection_generation(&self) -> Option<u64> {
        self.connection
    }
    async fn server_version(&mut self) -> Result<Option<String>> {
        Ok(self.version.clone())
    }
    fn server_may_answer_after(&mut self, most: std::time::Duration) {
        self.answers_after = most;
    }
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.send(sql)?;
        if !self.late.iter().any(|late| sql.contains(late)) {
            return Ok(self.answer(sql));
        }
        // Where only this side has the shorter limit, it stops the statement, and the session ends.
        if self.most != self.server_limit {
            self.connection = None;
            return Err(CollectionStop::TimedOut.error());
        }
        let ended_by_the_server = DatabaseCode::sql_state("57014");
        Err(Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, ended_by_the_server))
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}
impl TimedQuery for Session {
    fn shorten_statements(&mut self, most: std::time::Duration) {
        self.most = Some(self.most.map_or(most, |before| before.min(most)));
    }
    fn server_stops_after(&mut self, most: std::time::Duration) {
        assert_eq!(self.sent.last(), Some(&statement_limit_sql(most)), "nobody told the server");
        self.shorten_statements(most);
        self.server_limit = self.most;
    }
}
impl NoticeRead for Session {
    fn notices(&self) -> u64 {
        self.sent.iter().filter(|sql| self.warns_at.is_some_and(|text| sql.contains(text))).count() as u64
    }
}

/// Every statement is new to it.
struct Forgetful;
#[async_trait::async_trait]
impl SeenStatements for Forgetful {
    async fn known(&self, _: &CollectionTarget, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        Ok(vec![None; ids.len()])
    }
    async fn keep(&self, _: &CollectionTarget, _: Vec<SeenStatement>) -> Result<()> {
        Ok(())
    }
}

impl Session {
    fn new(server: &Row, recording: &Answers, budget: &CollectionBudget) -> Self {
        let allowance = QueryAllowance::of(allowed(budget));
        Self {
            version: server.text("version"),
            answers: of_server(server).or(recording.clone()),
            warns_at: None,
            answered_at: NOW,
            sent: vec![],
            shortened: vec![],
            answers_after: std::time::Duration::ZERO,
            answered_after: vec![],
            most: None,
            server_limit: None,
            late: vec![],
            connection: Some(1),
            allowance,
            most_sent: 0,
            begun_at: 0,
        }
    }

    /// The next capture of the same read, on a node that has these answers.
    fn next(&mut self, server: &Row, recording: &Answers, budget: &CollectionBudget) {
        self.answers = of_server(server).or(recording.clone());
        self.allowance.renew(allowed(budget));
        self.begun_at = self.sent.len();
    }

    fn send(&mut self, sql: &str) -> Result<()> {
        self.allowance.charge(1)?;
        self.sent.push(sql.into());
        self.most_sent = self.most_sent.max((self.sent.len() - self.begun_at) as u32);
        self.shortened.push(self.most);
        self.answered_after.push(self.answers_after);
        Ok(())
    }

    fn answer(&self, sql: &str) -> Vec<Row> {
        // All nodes were asked in between, and that took its time.
        if sql == clock_sql() && self.sent.iter().any(|sql| sql.contains("yb_servers_metrics()")) {
            return vec![row(&[("at", Some(self.answered_at))])];
        }
        self.answers.rows(sql).unwrap_or_else(|| panic!("no recording answers {sql}")).to_vec()
    }
}

/// A current server, the oldest release that is still maintained, an old one without the newer instruments, and a login that
/// sees only its own work.
fn servers() -> [Row; 4] {
    let schema = ("statement_schema", Some("public"));
    let instruments = [
        schema,
        ("ash_request_ids", Some("t")),
        ("ash_sessions", Some("t")),
        ("metrics", Some("on")),
        ("rpc_metrics", Some("on")),
        ("statement_info", Some("t")),
    ];
    let older = [("version", Some("PostgreSQL 15.12-YB-2025.2.9.1-b0")), ("global_views", None)];
    [
        probe(&instruments),
        probe(&[&instruments[..], &older].concat()),
        probe(&[schema, ("version", Some("PostgreSQL 11.2-YB-2.20.1.0-b0")), ("compatibility", Some("110002"))]),
        probe(&[schema, ("all_stats", Some("f"))]),
    ]
}

/// Asks this server for everything that the recordings of the read have an answer to. What it sent, and how it ended.
async fn play(read: &'static Read, server: &Row, budget: &CollectionBudget) -> (Session, Result<()>) {
    let mut recordings = (read.recordings)();
    if let Form::Pages(Pages::List(list)) = read.form
        && let WithoutRows::MaybeNotKept(kept) = list.without_rows
    {
        // Without rows it asks whether the server keeps any.
        recordings.push(Answers::default().to([kept.sql], [row(&[])]).to([""], []));
    }
    let mut session = Session::new(server, &recordings[0], budget);
    let ended = match read.form {
        // After the last recording the same server has time for another question.
        Form::Activity => polls(&mut session, server, [&recordings[..], &recordings[1..]].concat(), budget).await,
        // Nodes of a question without an answer have one of their own in the next read.
        Form::Operational => {
            let mut ended = Ok(());
            for silent in [SilentNodes::new(), operational::in_doubt(4)] {
                session.next(server, &recordings[0], budget);
                ended = operational::capture_after(silent, &mut session, budget.clone()).await.map(drop);
                if ended.is_err() {
                    break;
                }
            }
            ended
        }
        Form::NodeWork => {
            assert_eq!(recordings.len(), 3, "one for each trouble, and one about another node");
            let another = NodeId::parse(&"b".repeat(32)).unwrap();
            let asked = [(NODE, slow_storage(NODE)), (NODE, killed(None)), (another.as_str(), slow_storage(NODE))];
            questions(&mut session, server, recordings.iter().zip(asked), budget).await
        }
        _ => {
            let mut ended = Ok(());
            for recording in &recordings {
                session.next(server, recording, budget);
                ended = match read.form {
                    Form::MaintenanceProgress => progress_of(&mut session, budget).await,
                    _ => pages(&mut session, read.in_pages().unwrap(), budget).await,
                };
                if ended.is_err() {
                    break;
                }
            }
            ended
        }
    };
    (session, ended)
}

async fn polls(session: &mut Session, server: &Row, recordings: Vec<Answers>, budget: &CollectionBudget) -> Result<()> {
    let mut last = None;
    for recording in recordings {
        session.next(server, &recording, budget);
        let poll = activity::capture(session, HOST, PORT, budget, Approval::default()).await?;
        let (frame, answer) =
            poll.with_last_question(session, last.as_ref(), Some(&Forgetful), |_| std::future::ready(())).await?;
        let coverage = frame.snapshot.coverage;
        assert_eq!((coverage.unread_blockers, coverage.unread_texts), (vec![], None));
        let started = UtcInstant::parse("2020-01-01T05:00:00Z").unwrap();
        assert_eq!(coverage.server_started_at, Some(started), "a restart since the last poll ends every wait");
        last = Some(answer);
    }
    Ok(())
}

async fn progress_of(session: &mut Session, budget: &CollectionBudget) -> Result<()> {
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    let actor = ActivityRow::decode(&recorded::actor("42", false), "42", grammar)?.unwrap();
    let selected: BackendPoint = local::qualify(actor, NODE)?;
    let origin = RequestOrigin {
        target: &DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", HOST, PORT, None).into(),
        partition: &SourcePartition::Target,
        database_writable: None,
        observed_at: NOW,
        actor: &selected.key,
        statement_identity: selected.statement_identity.as_ref(),
        code: None,
    };
    progress::capture(session, HOST, PORT, origin, budget).await.map(drop)
}

async fn questions(
    session: &mut Session,
    server: &Row,
    asked: impl Iterator<Item = (&Answers, (&str, NodeWorkRequest))>,
    budget: &CollectionBudget,
) -> Result<()> {
    let grammar = culprit_yugabyte_portable::PROFILE.grammar();
    for (recording, (node, asked)) in asked {
        session.next(server, recording, budget);
        let asked = NodeWorkRequest {
            node: node.into(),
            from: "2020-01-01T05:59:10Z".into(),
            until: "2020-01-01T05:59:40Z".into(),
            trouble: asked.trouble,
        };
        let endpoint = native::node_work::Endpoint { host: HOST, port: PORT, grammar };
        native::node_work::capture(session, &endpoint, &asked, Approval::default()).await?;
    }
    Ok(())
}

async fn pages(session: &mut Session, read: PageRead, budget: &CollectionBudget) -> Result<()> {
    let mut capture = PageCapture::new(HOST.into(), PORT, fixture_owner(), read, budget.clone());
    capture.describe(session, Approval::default()).await?;
    let rows = session.query(&capture.request()?.sql, 0).await?;
    capture.decode(&rows, true)?;
    capture.recheck(session, Approval::default()).await.map(drop)
}

/// A smaller budget and another object change only the numbers in a statement.
fn shape(sql: &str) -> String {
    let mut shape = String::with_capacity(sql.len());
    for letter in sql.chars() {
        if !letter.is_ascii_digit() {
            shape.push(letter);
        } else if !shape.ends_with('#') {
            shape.push('#');
        }
    }
    shape
}

#[tokio::test]
async fn every_read_sends_exactly_the_statements_that_it_declares() {
    let mut promises = Promises::default();
    for read in READS {
        let (id, limit) = (read.declared.id, &read.declared.limit);
        let budget = CollectionBudget::default().intersection(limit);
        let mut stopped = vec![];
        for server in servers() {
            let known = decode_probe(&server, Some(NODE.into())).unwrap();
            let (session, ended) = play(read, &server, &budget).await;
            assert!(!session.allowance.refused(), "{id} needs more queries than it may send");
            assert!(!session.sent.iter().any(|sql| sql.contains("pg_sleep")), "{id} waits in the server");
            let sent: BTreeSet<_> = session.sent.iter().map(|sql| shape(sql)).collect();
            let declared: BTreeSet<_> = match read.declared.statements(&known) {
                Ok(statements) => statements.iter().map(|sql| shape(sql)).collect(),
                Err(refused) => {
                    let error = ended.expect_err(id);
                    assert_eq!(error.code, refused.code, "{id}");
                    stopped.push(error);
                    continue;
                }
            };
            match ended {
                Ok(()) => promises.statements(id, &declared, &sent),
                // It stopped before it could send the others.
                Err(error) => {
                    promises.statements(id, &declared, &declared.union(&sent).cloned().collect());
                    stopped.push(error);
                }
            }
        }
        assert!(stopped.len() < servers().len(), "{id} finishes on no server: {stopped:?}");
    }
    assert_eq!(promises.broken, [""; 0]);
}

/// Only its own file says how much time a read needs, so here stands what nobody may exceed without a reason.
#[test]
fn a_read_that_nobody_asked_for_has_short_deadlines() {
    for read in READS {
        let (id, limit) = (read.declared.id, &read.declared.limit);
        limit.validate().unwrap();
        let most = match read.form {
            // A node waits 5 seconds for each other one.
            Form::Operational => (6_000, 10_000),
            // Somebody waits for the answer to an open incident.
            Form::NodeWork => (1_500, 10_000),
            Form::Pages(_) if !read.declared.is_guarded() => {
                assert_eq!(*limit, CollectionBudget::upper_limits(), "{id}");
                continue;
            }
            _ => (1_000, 5_000),
        };
        assert_eq!((limit.statement_timeout_ms, limit.total_timeout_ms), most, "{id}");
    }
}

/// A higher limit would hide that a read asks more than before. Some need one more when they meet something rare.
#[tokio::test]
async fn a_read_that_repeats_may_send_no_more_statements_than_it_needs() {
    let guarded = READS.iter().filter(|read| read.declared.is_guarded());
    for read in guarded {
        let budget = CollectionBudget::default().intersection(&read.declared.limit);
        let mut most = 0;
        for server in servers() {
            most = most.max(play(read, &server, &budget).await.0.most_sent);
        }
        let (most, limit) = (most + SESSION_SETUP_QUERIES, read.declared.limit.max_queries);
        assert!((most..=most + 1).contains(&limit), "{} needs {most} and may send {limit}", read.declared.id);
    }
}

#[test]
fn each_collection_has_the_one_read_that_fills_it() {
    for read in READS {
        assert_eq!(Read::that_fills(read.collection).unwrap().declared.id, read.declared.id);
    }
    // They come from the log file of the server.
    assert!(Read::that_fills(Collection::Dataset(DatasetFields::NativeFailures)).is_none());
}

#[test]
fn a_probe_knows_what_the_samples_of_this_server_say_about_a_request() {
    let known = |requests: &'static str, sessions: &'static str| {
        let server = probe(&[("ash_request_ids", Some(requests)), ("ash_sessions", Some(sessions))]);
        decode_probe(&server, Some(NODE.into())).unwrap().ash_requests
    };
    assert_eq!(known("t", "t"), AshRequests::WithSession);
    assert_eq!(known("t", "f"), AshRequests::Named);
    assert_eq!(known("f", "t"), AshRequests::Unknown);
}

#[test]
fn a_release_covers_all_builds_of_it_and_a_later_release_is_read_like_the_newest_known_one() {
    let later = ["2026.10.0.0-b1", "2027.1.0.0-b1"];
    for version in ["2025.2.0.0-b0", "2026.1.2.0-b0", "2026.1.10.1-b7", "2026.1"].into_iter().chain(later) {
        assert!(admit(None, version).is_ok(), "{version}");
        assert!(admit(Some(approved("yugabyte.activity")), version).is_ok(), "{version}");
    }
    for version in ["2026.1.2.0-b0", "2026.1.10.1-b7", "2026.1"] {
        assert!(admit(Some(Releases::Only(&[NEWEST])), version).is_ok(), "{version}");
    }
    for (version, found) in [("2025.2.0.0-b0", "2025.2"), ("2026.10.0.0-b1", "2026.10"), ("2.20.1.0-b0", "2.20")] {
        let refused = admit(Some(Releases::Only(&[NEWEST])), version).unwrap_err();
        let expected = SourceRefusal::unapproved_release(&format!("YugabyteDB {found}"), &["YugabyteDB 2026.1"]);
        assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
    }
    for read in ["yugabyte.settings", "yugabyte.unknown"] {
        assert!(approved(read).is_empty(), "{read}");
    }
}

/// `docs/collector.md` names the releases of each read, in the same words as the refusal of another one.
#[test]
fn the_docs_name_the_releases_that_each_read_is_approved_for() {
    let reads = DECLARED.iter().filter(|read| read.is_guarded());
    let line = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let named = RELEASES.iter().map(|release| format!("YugabyteDB {}", release.name));
    let mut table = line(std::iter::once("Read".to_owned()).chain(named).collect());
    table.push_str(&format!("|---|{}\n", "---|".repeat(RELEASES.len())));
    for read in reads {
        let covers = |release: &Release| if read.approved().covers(release.numbers) { "yes" } else { "no" };
        let cells = RELEASES.iter().map(|release| covers(release).to_owned());
        table.push_str(&line(std::iter::once(format!("`{}`", read.id)).chain(cells).collect()));
    }
    let docs = include_str!("../../../../../../docs/collector.md");
    assert!(docs.contains(&table), "docs/collector.md needs this table:\n{table}");
}

/// What opens the server's own views and functions, beside those of PostgreSQL.
const OWN: &[(&str, &str)] = &[
    ("yb_active_session_history", "pg_read_all_stats"),
    ("yb_lock_status", "yb_db_admin"),
    ("yb_pg_stat_plans", "pg_read_all_stats"),
    ("yb_servers_metrics", "yb_db_admin"),
    ("yb_terminated_queries", "pg_read_all_stats"),
];

#[test]
fn a_row_names_the_right_that_opens_what_its_statements_read() {
    let mut wrong = vec![];
    for read in DECLARED {
        let own: BTreeSet<_> = read.rights.iter().flat_map(|right| right.right.split(" + ")).collect();
        let probes = servers().map(|server| decode_probe(&server, Some(NODE.into())).unwrap());
        let mut sent = vec![];
        for probe in &probes {
            let node = probe.own_node();
            let mut statements = read.statements(probe).unwrap_or_default();
            // It asks which views the server has and reads none of them. Every login may ask which node this is.
            let about_server = [probe_sql(), instruments_sql(), identity_sql(node), node.sql()];
            statements.retain(|sql| !about_server.contains(sql));
            sent.extend(statements.iter().map(|sql| sql.replace(&node.uuid(), "")));
        }
        let of_family = sent.iter().flat_map(|sql| rights::of_statement(sql).unwrap()).flatten();
        let of_server = OWN.iter().filter(|(name, _)| sent.iter().any(|sql| sql.contains(name)));
        let needed: BTreeSet<_> =
            of_family.map(|right| right.right).chain(of_server.map(|(_, right)| *right)).collect();
        if own != needed {
            wrong.push((read.id, own, needed));
        }
    }
    assert!(wrong.is_empty(), "read, rights of its row, rights of its statements: {wrong:#?}");
}

/// The type decides, not what a recording has there, so a place that is mostly empty counts too.
/// `dev/generated_bindings.py` runs this, because only there the types say what they look like.
#[ts_rs::writer]
#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    use crate::{evidence::YsqlTerminationObservation, maintenance_progress::YsqlMaintenanceProgressObservation};
    use culprit_protocol::declared_reads::test_support::contracts::says_what_it_masks;
    macro_rules! rows {
        (
            poll { $($poll:tt)* }
            shared { $($shared:tt)* }
            own { $($own:ident = $own_read:ty => $own_fact:ident($own_row:ty);)* }
            asked { $($asked:ident = $asked_read:ty => $asked_fact:ident($asked_row:ty);)* }
        ) => {
            // No row of a node has a request.
            $(says_what_it_masks::<$own_row, ()>();)*
            $(says_what_it_masks::<$asked_row, ()>();)*
        };
    }
    every_read! { rows }
    // Rows of YugabyteDB in a dataset that every engine has.
    says_what_it_masks::<YsqlTerminationObservation, ()>();
    says_what_it_masks::<YsqlMaintenanceProgressObservation, ()>();
    says_what_it_masks::<trial::read::YsqlLocalTablet, ()>();
}
