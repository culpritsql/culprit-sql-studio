//! Every row runs against servers that answer by the text of a statement, so a row and its reader must agree on that text.
use super::*;
use crate::{
    backend_activity,
    catalog_scan::TABLE_NUMBERS,
    family::{self, rights, scripted::Answers, server_log::connection::log_server::LogServer},
    fixtures::{
        job_rows,
        scripted::{AT, member, row},
        sessions::{self, session},
        writer_rows,
    },
    instance::{MetadataCatalogs, decode_instance, instance_sql, metadata_sql},
    memory, prepared_transactions,
    reads::{
        declaration::{SINCE_15, SINCE_16, check_release},
        focused::ReadEndpoint,
        native::{
            activity::{blocking::capture as locks, decode_row},
            jobs,
            local_context::Context,
            readable_secondary_recovery::acquire as recovery,
            sequences, subscription_writers, transaction_metadata as transaction,
        },
        paged::PageRequest,
        progress::reader::{self as progress, Mode},
    },
    relation_locks,
    retention::{self, RetentionCoverage},
    statements::shipped_catalog,
    timescale::jobs::NUMBERS_OF_RUNS,
};
use culprit_model::{
    ActivityKey, NativeIdentity, UtcInstant, coverage::UnplacedAnswer, error::SourceRefusal, releases::Release,
};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, LocalResourceReadScope, NativeReadContext, QueryAllowance,
    RecipePurpose,
    list_parts::Took,
    query_definitions::seen::{SeenStatement, SeenStatements},
    request_work::RequestOrigin,
    text_query::{MeteredQuery, QueryRead, ReadBinding, Row, SESSION_SETUP_QUERIES, TimedQuery},
};
use std::collections::BTreeSet;

mod blocking;
mod limits;
mod measured_cost;
#[ts_rs::writer]
mod texts;
mod trial;

const HOST: &str = "fixture.invalid";
const PORT: u16 = 9;
const VERSIONS: [u32; 9] = [120_000, 130_000, 140_000, 150_000, 160_000, 170_000, 180_000, 190_000, 200_000];

/// A server's role and two permissions or extension states, which no statement reads at once.
#[derive(Clone, Copy)]
struct Host {
    version: u32,
    standby: bool,
    first: bool,
    second: bool,
    profiled: bool,
    lock_at: &'static str,
    lock_complete: bool,
}

impl Host {
    fn cases(version: u32) -> impl Iterator<Item = Self> {
        (0..16).map(move |case| Self {
            version,
            standby: case & 1 != 0,
            first: case & 2 != 0,
            second: case & 4 != 0,
            profiled: case & 8 != 0,
            lock_at: AT,
            lock_complete: true,
        })
    }

    fn metadata(&self) -> Row {
        let flag = |set| Some(if set { "t" } else { "f" });
        let counters = shipped_catalog(self.version);
        let columns = serde_json::to_string(&counters.columns).unwrap();
        row(&[
            ("build", Some(&format!("PostgreSQL {}.0", self.version / 10_000))),
            ("database_oid", Some("16384")),
            ("database", Some("shop")),
            ("version", Some(&self.version.to_string())),
            ("block_bytes", Some("8192")),
            ("standby", flag(self.standby)),
            ("started_at", Some("2026-11-14T00:00:00Z")),
            ("observed_at", Some(AT)),
            ("full_visibility", flag(true)),
            ("counter_member_access", flag(self.first)),
            ("replay_pause_requested_access", flag(self.first)),
            ("replay_pause_state_access", flag(self.second)),
            ("pgss_schema", Some("public")),
            ("pgss_columns", Some(&columns)),
            ("pgss_info", flag(self.first && counters.info)),
            ("pgss_version", counters.extension_version.as_deref()),
            ("pgss_max_entries", Some("5001")),
        ])
    }

    /// The first state has more tables than one statement of a list takes. When a list ends, there is a new one.
    fn tables(&self, again: bool) -> Vec<Row> {
        let there_are = if self.first { 600 } else { 2 } + u32::from(again);
        let table = |oid: u32| {
            row(&[("table_oid", Some(&oid.to_string())), ("schema_name", Some("public")), ("table_name", Some("t"))])
        };
        (1..=there_are).map(table).collect()
    }

    /// The first state writes the log as CSV. In the second, the login may read every file and needs no function of ours.
    fn log(&self) -> LogServer {
        const CSV: &str = "2026-11-14 12:00:00.000 UTC,\"app\",\"shop\",539,\"client.invalid:54320\",6915c000.21b,7,\"SELECT\",\
                           2026-11-14 11:30:00 UTC,4/42,838,ERROR,53200,\"out of memory\",,,,,,\"SELECT 1\",,,\"shop\",\
                           \"client backend\",,0\n";
        LogServer {
            destinations: if self.first { "stderr, csvlog" } else { "stderr, jsonlog" },
            reads_files: self.second,
            has_function: !self.second,
            reads_log: !self.second,
            ..LogServer::with(&[("postgresql.json", &server_log::recorded_log()), ("postgresql.csv", CSV)])
        }
    }

    /// The second state has one statement more than a read lists.
    fn survey(&self) -> Row {
        let statements = (culprit_check_kit::statement_changes::MAX_LISTED + u32::from(self.second)).to_string();
        let work = ["w0", "w1", "w2", "w3", "w4", "calls"].map(|name| (name, Some("1")));
        row(&[&work[..], &[("statements", Some(statements.as_str())), ("observed_at", Some(AT))]].concat())
    }

    /// The first state gives the aggregates their newest column. The second hides the older views and the catalog.
    fn job_views(&self) -> Vec<Row> {
        let hidden = |row: Row| {
            let row = job_rows::replace(&row, "columns", None);
            job_rows::replace(&job_rows::replace(&row, "view_oid", None), "can_select", None)
        };
        let mut views = job_rows::catalog();
        views[4] = job_rows::aggregates(&views[4], self.first, !self.second);
        if self.second {
            views[1] = hidden(views[1].clone());
            views[2] = hidden(views[2].clone());
        }
        views
    }
}

struct Session {
    host: Host,
    /// The rows of the page that is read.
    page: Answers,
    sent: Vec<String>,
    allowance: QueryAllowance,
}

impl Session {
    fn on(host: Host, allowance: QueryAllowance) -> Self {
        Self { host, page: Answers::default(), sent: vec![], allowance }
    }
}

/// What the collector lets a read send that it starts by itself, after the driver has set up the session.
fn allowance(read: Read) -> QueryAllowance {
    let budget = read.bounded(&CollectionBudget::default());
    QueryAllowance::of(budget.max_queries - SESSION_SETUP_QUERIES)
}

#[async_trait::async_trait]
impl QueryRead for Session {
    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.send(sql)?;
        Ok(self.answer(sql))
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}
impl MeteredQuery for Session {
    fn queries(&self) -> u32 {
        SESSION_SETUP_QUERIES + self.sent.len() as u32
    }
}

impl TimedQuery for Session {
    fn shorten_statements(&mut self, _: std::time::Duration) {}
}

/// A store that has forgotten every statement.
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
    fn send(&mut self, sql: &str) -> Result<()> {
        self.allowance.charge(1)?;
        self.sent.push(sql.into());
        Ok(())
    }

    /// In the first state another session has a lock on what the first statement of this kind wants to lock.
    fn refusal(&self, sql: &str) -> Option<culprit_model::Error> {
        use culprit_model::{
            Error, ErrorCode,
            error::{DatabaseCode, DatabaseFailure},
        };
        let is_first = self.sent.iter().filter(|before| *before == sql).count() == 1;
        let is_locked = self.host.first && is_first && sql.contains("lock_timeout");
        is_locked.then(|| Error::database(ErrorCode::Timeout, DatabaseFailure::Other, DatabaseCode::sql_state("55P03")))
    }

    fn answer(&self, sql: &str) -> Vec<Row> {
        // The server's state says how many tables there are, because that decides in which parts their list comes.
        if sql.starts_with(TABLE_NUMBERS) {
            return self.host.tables(self.sent.iter().filter(|before| *before == sql).count() > 1);
        }
        if let Some(rows) = self.page.rows(sql) {
            return rows.to_vec();
        }
        if let Some(rows) = self.host.log().rows(sql).unwrap() {
            return rows;
        }
        let version = self.host.version;
        let is = |known: String| shape(&known) == shape(sql);
        let catalogs = [MetadataCatalogs::Activity, MetadataCatalogs::Statements, MetadataCatalogs::Operational];
        let coverage = |standby| serde_json::to_string(&retention::read::coverage(standby)).unwrap();
        let [.., holders] = sequences::statements(version, 1);
        match sql {
            // By now it isn't locked any more.
            _ if is(holders) => vec![],
            _ if catalogs.into_iter().any(|catalogs| sql == metadata_sql(catalogs)) => vec![self.host.metadata()],
            _ if sql == instance_sql(version).unwrap() => vec![member("127.0.0.1")],
            _ if sql == memory::access_sql() => {
                vec![row(&[("can_read", Some(if self.host.second { "t" } else { "f" }))])]
            }
            _ if sql == family::catalog::withheld_sql() => {
                vec![row(&["tables", "filtered", "sequences"].map(|kind| (kind, Some("f"))))]
            }
            _ if sql == backend_activity::blocking_edges_sql() => {
                vec![row(&[("pid", Some("42")), ("owners", Some("[0,43]"))])]
            }
            _ if is(backend_activity::blocking_owner_context_sql(version, &[43].into())) => {
                vec![session("43", version)]
            }
            _ if is(backend_activity::poll_blockers_sql(version, activity::MAX_BLOCKERS)) => {
                sessions::poll(version).rows(sql).unwrap().to_vec()
            }
            _ if sql == prepared_transactions::holders_sql() => sessions::poll(version).rows(sql).unwrap().to_vec(),
            _ if sql.starts_with("WITH k AS ") => vec![self.host.survey()],
            _ if sql.contains("cleanup_holders") => vec![row(&[
                ("native_source", Some(RetentionCoverage::SOURCE)),
                ("native_values", Some(&coverage(self.host.standby))),
            ])],
            _ if sql.contains("timescaledb_information") && sql.contains("view_oid") => self.host.job_views(),
            _ if sql == crate::subscription_writers::query() => {
                vec![writer_rows::asked(Some("orders"))]
            }
            _ if sql.contains("pg_recovery_process") => {
                Read::ReadableSecondaryRecovery.recorded(version, true).rows(sql).unwrap().to_vec()
            }
            _ if is(relation_locks::focused_locks_sql()) => {
                vec![sessions::snapshot_lock(self.host.lock_at, self.host.lock_complete)]
            }
            _ if sql.contains("pg_stat_progress") || sql.contains("query_bytes") || sql.contains("snapshot_rows") => {
                vec![]
            }
            _ if self.host.second && is(backend_activity::poll_sql(version, 1)) => vec![calm_session(version)],
            _ if sql.contains("pg_stat_activity") || sql.contains("pg_stat_get_activity") => {
                vec![session("42", version)]
            }
            _ => vec![],
        }
    }
}

/// Session 42 waits for nobody. A server that names statements says which one it runs.
fn calm_session(version: u32) -> Row {
    const COLUMNS: [&str; 11] = [
        "observed_at",
        "pid",
        "backend_type",
        "backend_start",
        "query_start",
        "transaction_start",
        "database_oid",
        "database",
        "state",
        "elapsed_ms",
        "transaction_ms",
    ];
    let session = session("42", version);
    let named = ("query_id".to_owned(), (version >= 140_000).then(|| "7".to_owned()));
    Row::from_fields(COLUMNS.map(|name| (name.to_owned(), session.text(name))).into_iter().chain([named]))
}

struct Admitted;
impl ReadBinding for Admitted {
    fn ensure_active(&self) -> Result<()> {
        Ok(())
    }
    fn check_connection(&self, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn bind_server(&self, _: &NativeReadContext, _: Option<&UnplacedAnswer>, _: Option<u64>) -> Result<()> {
        Ok(())
    }
    fn verify_server(&self, _: &NativeReadContext, _: Option<&UnplacedAnswer>, _: Option<u64>) -> Result<()> {
        Ok(())
    }
}

/// The request that an earlier activity read saw on this server.
struct Seen {
    context: NativeReadContext,
    actor: ActivityKey,
    statement: NativeIdentity,
}
impl Seen {
    async fn on(host: Host) -> Result<Self> {
        let mut session = Session::on(host, QueryAllowance::of(u32::MAX));
        let metadata = native::metadata::activity(&mut session, HOST, PORT).await?;
        let owner = Context::observe(&mut session, &metadata).await?.unwrap();
        let point = decode_row(sessions::session("42", host.version), "16384")?.facts.unwrap();
        let statement = point.statement_identity.unwrap();
        Ok(Self { context: owner.read_context()?, actor: point.key, statement })
    }
    fn origin(&self) -> RequestOrigin<'_> {
        RequestOrigin {
            target: &self.context.target,
            partition: &self.context.partition,
            database_writable: self.context.database_writable,
            observed_at: AT,
            actor: &self.actor,
            statement_identity: Some(&self.statement),
            code: None,
        }
    }
}

async fn run(read: Read, session: &mut Session, host: Host) -> Result<()> {
    let budget = read.bounded(&CollectionBudget::default());
    let grammar = fixture_owner().grammar();
    let profile: Option<&dyn ReadBinding> = host.profiled.then_some(&Admitted);
    let seen = Seen::on(host).await?;
    match read {
        Read::Activity => {
            let poll = activity::capture(session, HOST, PORT, &budget, profile, None).await?;
            let coverage = poll.with_last_question(session, Some(&Forgetful)).await.snapshot.coverage;
            assert_eq!((coverage.unread_blockers, coverage.unread_texts), (vec![], None));
            let started = UtcInstant::parse("2026-11-14T00:00:00Z").unwrap();
            assert_eq!(coverage.server_started_at, Some(started), "a restart since the last poll ends every wait");
            Ok(())
        }
        Read::MaintenanceProgress | Read::CurrentRequestWork => {
            let mode = if matches!(read, Read::MaintenanceProgress) { Mode::Retained } else { Mode::CurrentWork };
            progress::capture(session, (HOST, PORT), 42, Some(seen.origin()), &budget, mode, grammar).await.map(drop)
        }
        Read::Jobs => {
            jobs::capture_with_objectives(session, HOST, PORT, &budget, &Default::default(), None, None).await.map(drop)
        }
        Read::NativeFailures => server_log::capture(session, (HOST, PORT), &budget, None, None).await.map(drop),
        Read::Blocking => {
            let selection = locks::BlockingSelection {
                origin: seen.origin(),
                original_database_oid: Some("16384"),
                budget: &budget,
                grammar,
            };
            Box::pin(locks::capture(session, HOST, PORT, selection, profile, Ok(None))).await.map(drop)
        }
        Read::ReadableSecondaryRecovery => {
            let execution = LocalResourceReadScope::from_context(&seen.context)?;
            let selection =
                recovery::RecoverySelection { execution: &execution, original: seen.origin(), budget: &budget };
            Box::pin(recovery::capture(session, HOST, PORT, selection, profile, Ok(None))).await.map(drop)
        }
        Read::TransactionMetadata => {
            let selection = transaction::TransactionSelection {
                execution: &LocalResourceReadScope::from_context(&seen.context)?,
                key: &seen.actor,
                statement: &seen.statement,
                continuation: None,
            };
            let endpoint = ReadEndpoint { host: HOST.into(), port: PORT, grammar, budget, approved: Ok(None) };
            Box::pin(transaction::capture(session, selection, &endpoint)).await.map(drop)
        }
        Read::SubscriptionWriters => {
            let selection = subscription_writers::SubscriptionSelection {
                execution: &LocalResourceReadScope::from_context(&seen.context)?,
                subscription: &writer_rows::orders(),
            };
            let endpoint = ReadEndpoint { host: HOST.into(), port: PORT, grammar, budget, approved: Ok(None) };
            Box::pin(subscription_writers::capture(session, selection, &endpoint)).await.map(drop)
        }
        Read::Page(page) => {
            let subject = match read.declared().subjects {
                [RecipeSubject::Shared(_)] => {
                    CollectionSubject::Shared { resource: decode_instance(&member("127.0.0.1"))?.identity }
                }
                _ => CollectionSubject::Database,
            };
            let request = PageRequest {
                owner: fixture_owner(),
                subject,
                approved: None,
                budget,
                read: page,
                host: HOST.into(),
                port: PORT,
                earlier: None,
            };
            let metadata = request.metadata(session).await?;
            let (header, statement, mut observation) = request.describe(session, metadata, profile).await?;
            assert_eq!(
                header.settings.is_some(),
                page == PageRead::Settings,
                "only settings say of which server they are"
            );
            session.page = read.recorded(host.version, host.standby);
            let mut records = 0;
            let mut statement = Some(statement);
            while let Some(sent) = statement {
                session.send(&sent.sql)?;
                let time = std::time::Duration::from_millis(1);
                let took = Took { statement: time, read: time };
                if let Some(refusal) = session.refusal(&sent.sql) {
                    statement = observation.after_refusal(&refusal, took).ok_or(refusal)?;
                    continue;
                }
                records += observation.decode(&session.answer(&sent.sql), true)?.len();
                statement = observation.next_statement(took);
            }
            records += observation.rest()?.len();
            assert!(records > 0, "nobody knows what {} makes of a row", read.declared().id);
            let after = observation.metadata(session).await?;
            observation.recheck(session, after).await.map(drop)
        }
    }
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
async fn every_read_sends_exactly_the_statements_of_its_row() {
    for &read in Read::ALL {
        let declared_read = read.declared();
        let id = declared_read.id;
        let mut finished = false;
        for version in VERSIONS {
            let row = declared_read.statements(&version);
            let refused = row.is_err();
            let declared: BTreeSet<_> = row.unwrap_or_default().iter().map(|sql| shape(sql)).collect();
            let mut sent = BTreeSet::new();
            let mut finished_here = false;
            for host in Host::cases(version) {
                let mut session = Session::on(host, allowance(read));
                let outcome = run(read, &mut session, host).await;
                assert!(!session.allowance.refused(), "{} needs more queries than it may send to {version}", id);
                assert!(!refused || outcome.is_err(), "{} has no statements for {version}", id);
                finished_here |= outcome.is_ok();
                sent.extend(session.sent.iter().map(|sql| shape(sql)));
            }
            if refused {
                continue;
            }
            let undeclared: Vec<_> = sent.difference(&declared).collect();
            assert!(undeclared.is_empty(), "{} sends {version} what its row leaves out: {undeclared:#?}", id);
            if finished_here {
                let unsent: Vec<_> = declared.difference(&sent).collect();
                assert!(unsent.is_empty(), "{} never sends {version} a statement of its row: {unsent:#?}", id);
            }
            let approved = declared_read.approved().covers(&[version / 10_000]);
            assert!(finished_here || !approved, "{} is approved for {version} and doesn't finish there", id);
            finished |= finished_here;
        }
        assert!(finished, "{} finishes on no server, so its row is not proven", id);
    }
}

/// The server that answers has to be the one of the question and the one on which the request was seen.
#[tokio::test]
async fn a_question_about_a_standby_ends_on_another_server_before_it_looks_for_the_request() {
    let host = Host::cases(180_000).find(|host| host.standby && host.first && host.second && !host.profiled).unwrap();
    let here = Seen::on(host).await.unwrap();
    let mut elsewhere = Seen::on(host).await.unwrap();
    elsewhere.context.database_writable = Some(true);
    for (asked, seen, answers) in [(&here, &here, true), (&here, &elsewhere, false), (&elsewhere, &here, false)] {
        let mut session = Session::on(host, QueryAllowance::of(u32::MAX));
        let execution = LocalResourceReadScope::from_context(&asked.context).unwrap();
        let budget = CollectionBudget::default();
        let selection = recovery::RecoverySelection { execution: &execution, original: seen.origin(), budget: &budget };
        let read = Box::pin(recovery::capture(&mut session, HOST, PORT, selection, None, Ok(None))).await;
        let refused = read.err().map(|error| error.code);
        assert_eq!(refused, (!answers).then(|| CollectionStop::SourceChanged.error().code));
        assert_eq!(session.sent.len() > 2, answers, "{:?}", session.sent);
    }
}

#[test]
fn each_capture_keeps_its_queries_and_its_deadline() {
    for (&place, read) in Read::ALL.iter().zip(READS) {
        assert_eq!(place.declared().id, read.id);
        assert_eq!(place.guarded_templates().is_ok(), read.is_guarded(), "{}", read.id);
        read.limit.validate().unwrap();
        let queries = match place {
            Read::Page(PageRead::Settings | PageRead::StatementDefinitions) => 6,
            Read::Page(PageRead::Tables | PageRead::Indexes) => {
                assert_eq!((read.limit.max_queries, read.limit.total_timeout_ms), (115, 15_000), "{}", read.id);
                assert_eq!((read.limit.statement_timeout_ms, read.limit.max_snapshot_rows), (1_000, 100_000));
                continue;
            }
            Read::Page(PageRead::Sequences) => {
                assert_eq!((read.limit.max_queries, read.limit.total_timeout_ms), (115, 15_000));
                assert_eq!((read.limit.statement_timeout_ms, read.limit.max_snapshot_rows), (5_000, 100_000));
                continue;
            }
            Read::Page(PageRead::StatementCounters) => 7,
            Read::Activity | Read::CurrentRequestWork => 8,
            Read::ReadableSecondaryRecovery => 9,
            Read::MaintenanceProgress | Read::Jobs => 11,
            Read::TransactionMetadata => 12,
            Read::SubscriptionWriters => 8,
            Read::NativeFailures => 19,
            Read::Blocking => 27,
            Read::Page(PageRead::Cleanup) => {
                // One row says what the read covers.
                assert_eq!(read.limit.max_snapshot_rows as usize, crate::retention::MAX_RETENTION_HOLDERS + 1);
                8
            }
            Read::Page(PageRead::Operational | PageRead::InstanceOperational | PageRead::Replication) => 8,
            Read::Page(page) => {
                let of_a_scan = matches!(
                    page,
                    PageRead::Columns
                        | PageRead::ForeignKeys
                        | PageRead::CheckConstraints
                        | PageRead::Objects
                        | PageRead::Triggers
                        | PageRead::Partitions
                        | PageRead::Statistics
                );
                // A new list says in its own file how much it may ask, and nowhere else.
                assert!(!of_a_scan || read.limit == CollectionBudget::upper_limits(), "{}", read.id);
                continue;
            }
        };
        assert_eq!(read.limit.max_queries, queries, "{}", read.id);
        assert_eq!((read.limit.statement_timeout_ms, read.limit.total_timeout_ms), (1_000, 5_000));
        let tighter =
            CollectionBudget { statement_timeout_ms: 37, total_timeout_ms: 43, max_queries: 1, ..read.limit.clone() };
        assert_eq!(place.bounded(&tighter), tighter);
    }
}

#[test]
fn a_read_refuses_only_a_release_that_it_cannot_go_to_and_names_it() {
    assert!(check_release(None, 150_004).is_ok());
    for version in [130_000, 180_006, 190_000, 200_001] {
        assert!(check_release(Some(Releases::Every), version).is_ok(), "{version}");
    }
    for version in [160_000, 190_000, 200_001] {
        assert!(check_release(Some(SINCE_16), version).is_ok(), "{version}");
    }
    let since_15 = &["PostgreSQL 15", "PostgreSQL 16", "PostgreSQL 17", "PostgreSQL 18", "PostgreSQL 19"][..];
    const ONLY_18: Releases = Releases::Only(&[Release { name: "18", numbers: &[18] }]);
    for (approved, version, found, named) in [
        (SINCE_15, 149_999, "PostgreSQL 14", since_15),
        (SINCE_16, 159_999, "PostgreSQL 15", &since_15[1..]),
        (ONLY_18, 170_006, "PostgreSQL 17", &["PostgreSQL 18"]),
        (ONLY_18, 190_000, "PostgreSQL 19", &["PostgreSQL 18"]),
    ] {
        let refused = check_release(Some(approved), version).unwrap_err();
        assert_eq!(refused.diagnostic().unwrap().refusal, Some(SourceRefusal::unapproved_release(found, named)));
    }
}

#[test]
fn a_row_names_the_right_that_opens_what_its_statements_read() {
    let mut wrong = vec![];
    for read in READS {
        let own: BTreeSet<_> = read.rights.iter().map(|right| right.right).collect();
        let sent: Vec<_> = VERSIONS.iter().filter_map(|version| read.statements(version).ok()).flatten().collect();
        let timescale = sent.iter().any(|sql| sql.contains("timescaledb_information."));
        // Everybody may read this one sequence. Any other still needs its right.
        let of_views = sent.iter().flat_map(|sql| rights::of_statement(&sql.replace(NUMBERS_OF_RUNS, "")).unwrap());
        let needed: BTreeSet<_> =
            of_views.chain(timescale.then_some(jobs::RIGHTS)).flatten().map(|right| right.right).collect();
        if own != needed {
            wrong.push((read.id, own, needed));
        }
    }
    assert!(wrong.is_empty(), "read, rights of its row, rights of its statements: {wrong:#?}");
}

/// Two reads fill the same dataset if one is about a database and the other about its server.
#[test]
fn a_dataset_of_a_database_or_of_a_server_has_its_own_read() {
    use DatasetFields::{Jobs, NativeFailures, Operational, Tables};
    let filled = |dataset, of_a_server| Read::that_fills(Fills::Dataset(dataset), of_a_server);
    for (dataset, of_a_database, of_a_server) in [
        (Operational, Some(Read::Page(PageRead::Operational)), Some(Read::Page(PageRead::InstanceOperational))),
        (Tables, Some(Read::Page(PageRead::Tables)), None),
        (Jobs, Some(Read::Jobs), None),
        (NativeFailures, None, Some(Read::NativeFailures)),
    ] {
        assert_eq!((filled(dataset, false), filled(dataset, true)), (of_a_database, of_a_server), "{dataset:?}");
    }
}

/// The lists that the compiler makes of the table. Nobody else would see that one of them stops early.
#[test]
fn what_everybody_learns_of_the_table_has_each_of_its_reads() {
    assert_eq!(LISTED.map(|read| read.id).as_slice(), READS.iter().map(|read| read.id).collect::<Vec<_>>());
    let others = crate::scan_sources::SCAN_SOURCES.others;
    let of_the_scan = crate::scan_sources::SCAN_SOURCES.archive;
    for source in READS.iter().flat_map(|read| read.sources) {
        assert!(others.contains(source) || of_the_scan.contains(source), "no archive knows {source}");
    }
    assert!(!others.contains(&""), "{others:?}");
}

#[test]
fn a_list_is_short_without_a_right_to_the_sessions_of_others() {
    let both = [rights::TABLES, rights::ALL_STATS].concat();
    let lists: [&[_]; 4] = [&[], rights::TABLES, rights::ALL_STATS, &both];
    assert_eq!(lists.map(page::needs_all_stats), [false, false, true, true]);
}

#[test]
fn a_read_without_a_policy_is_approved_for_no_release() {
    assert_eq!(approved("postgres.transaction-metadata"), SINCE_16);
    for read in ["postgres.columns", "postgres.unknown"] {
        assert!(approved(read).is_empty(), "{read}");
    }
}

/// Nobody has seen the next release yet. Its server gets the statements of the newest one that is known.
#[test]
fn a_later_release_gets_the_statements_of_the_newest_known_one() {
    let newest = version_of(RELEASES.last().unwrap());
    let sent = |read: &Declared, version: u32| {
        let statements = read.statements(&version).unwrap();
        // Some rows say which server they come from.
        statements.iter().map(|sql| sql.replace(&version.to_string(), "its version")).collect::<Vec<_>>()
    };
    for read in READS {
        assert_eq!(sent(read, newest + 10_000), sent(read, newest), "{}", read.id);
    }
}

/// `docs/collector.md` names the releases of each read, in the same words as the refusal of another one.
#[test]
fn the_docs_name_the_releases_that_each_read_is_approved_for() {
    let reads: Vec<_> = READS.iter().filter(|read| read.is_guarded()).collect();
    let line = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let mut table = line(
        std::iter::once("Read".to_owned())
            .chain(RELEASES.iter().map(|release| format!("PostgreSQL {}", release.name)))
            .collect(),
    );
    table.push_str(&format!("|---|{}\n", "---|".repeat(RELEASES.len())));
    for read in reads {
        let covers = |release: &Release| if read.approved().covers(release.numbers) { "yes" } else { "no" };
        let approved = RELEASES.iter().map(|release| covers(release).to_owned());
        table.push_str(&line(std::iter::once(format!("`{}`", read.id)).chain(approved).collect()));
    }
    let docs = include_str!("../../../../../../docs/collector.md");
    assert!(docs.contains(&table), "docs/collector.md needs this table:\n{table}");
}
