//! Opt-in verification against dev/yugabyte/cluster.compose.yml, never an application database.
use super::database_tests::AcquireSnapshot;
use culprit_model::{AdviceDisclosure, Capability, Engine, error::Error, snapshot_options::SnapshotOptions, t};
use culprit_model::{
    coverage::{Coverage, SourceState},
    workload::CounterScope,
};
use culprit_pgwire::rows::tagged;
use culprit_pgwire_host::{BorrowedQuery, BorrowedRead, COLLECTOR};
use culprit_pgwire_host::{INTERACTIVE, query_one};
use culprit_portable_roster::engine_ids;
use culprit_protocol::connection::ConnectionSpec;
use culprit_yugabyte_knowledge::evidence::scan::{activity_history, termination_history};
use culprit_yugabyte_knowledge::scan::{IndexPopulation, YugabyteWorkload};
use culprit_yugabyte_provider::{YugabyteProvider, native_test_support as native, sources};
use std::collections::BTreeSet;
use whole::whole;

mod hanging;
pub(super) mod names;
mod whole;

pub(super) static CLUSTER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const WORK: &str = "/* native-cluster-workload */ SELECT sum(id) FROM public.cluster_probe WHERE id>0";
const POOLED_OBSERVATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
pub(super) enum Endpoint {
    First,
    Second,
    Third,
    /// The connection manager of the third node.
    Pool,
    /// The server that a test starts beside the first one.
    Beside,
}

impl Endpoint {
    pub(super) fn service(self) -> &'static str {
        self.storage().0
    }

    /// Its container, and the port on which its storage server answers there.
    fn storage(self) -> (&'static str, u16) {
        match self {
            Self::First => ("yb1", 9100),
            Self::Second => ("yb2", 9100),
            Self::Third | Self::Pool => ("yb3", 9100),
            Self::Beside => ("yb1", 9101),
        }
    }

    /// Its ID as the storage server says it itself. No statement is involved.
    pub(super) fn node(self) -> String {
        let (service, port) = self.storage();
        let asks = format!("bin/yb-ts-cli --server_address=$HOSTNAME:{port} status");
        let status = docker().args(["exec", &container(service), "bash", "-c", &asks]).output().unwrap();
        let status = String::from_utf8(status.stdout).unwrap();
        let id = status.split_once("permanent_uuid: \"").and_then(|(_, rest)| rest.split_once('"'));
        id.unwrap_or_else(|| panic!("{self:?} doesn't say who it is: {status}")).0.replace('-', "")
    }

    fn port(self) -> u16 {
        let (variable, default) = match self {
            Self::First => ("CULPRIT_YSQL_CLUSTER_PORT_1", 55436),
            Self::Second => ("CULPRIT_YSQL_CLUSTER_PORT_2", 55437),
            Self::Third => ("CULPRIT_YSQL_CLUSTER_PORT_3", 55438),
            Self::Pool => ("CULPRIT_YSQL_CLUSTER_PORT_POOL", 55439),
            Self::Beside => ("CULPRIT_YSQL_CLUSTER_PORT_BESIDE", 55440),
        };
        std::env::var(variable).map_or(default, |port| port.parse().expect("the owned fixture's loopback port"))
    }
}

#[tokio::test]
#[ignore = "requires the seeded disposable three-node cluster and CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_virtual_indexes_refuse_pooled_backend_memory_before_extension_calls() {
    let _fixture = CLUSTER.lock().await;
    let provider = YugabyteProvider::new(&spec(Endpoint::Pool, "culprit_cluster_app")).unwrap();
    let error = provider
        .explain_hypothetical(
            "SELECT * FROM public.cluster_probe WHERE payload='fixture'",
            &["CREATE INDEX ON public.cluster_probe(payload ASC)".into()],
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::Unsupported);
    assert!(error.message.contains("direct YSQL backend"));
    assert!(error.hint.as_deref().unwrap().contains("No virtual index was registered"));
}

pub(super) fn spec(endpoint: Endpoint, user: &str) -> ConnectionSpec {
    assert_eq!(
        std::env::var("CULPRIT_YSQL_CLUSTER_TEST").as_deref(),
        Ok("1"),
        "Start and seed dev/yugabyte/cluster.compose.yml, then set CULPRIT_YSQL_CLUSTER_TEST=1"
    );
    let mut spec = ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(endpoint.port()),
        user: Some(user.into()),
        database: Some("culprit_cluster".into()),
        environment: culprit_model::Environment::Local,
        ..Default::default()
    };
    spec.options.insert("sslmode".into(), "disable".into());
    spec
}

async fn reader(endpoint: Endpoint) -> culprit_pgwire::ObservedSession {
    let roster = culprit_portable_roster::builtin_roster();
    {
        let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
        culprit_yugabyte_provider::native_test_connector(&spec(endpoint, "culprit_cluster_monitor"), owner)
    }
    .unwrap()
    .connect_observed(COLLECTOR)
    .await
    .unwrap()
}

/// The statements of every node that this one asks.
async fn workload(session: &culprit_pgwire::ObservedSession) -> YugabyteWorkload {
    whole("the statements", async || {
        let p = native::read_probe(session.fixture_client()).await.unwrap();
        assert_eq!([p.cluster, p.global], [p.has_global_views; 2]);
        let (before, mut coverage) = (session.notices(), Coverage::default());
        let mut read = BorrowedRead::new(session);
        let seen = native::read_workload(&mut read, &p, 100, &mut coverage, fixture_owner().spec()).await;
        seen.filter(|seen| seen.counter_set.as_ref().is_some_and(|nodes| nodes.complete))
            .ok_or_else(|| format!("{} warnings, {:#?}", session.notices() - before, coverage.outcomes()))
    })
    .await
}

#[tokio::test]
#[ignore = "requires the seeded disposable three-node cluster and CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_aggregation_resets_resources_and_pooled_session_guards() {
    let roster = culprit_portable_roster::builtin_roster();
    let _fixture = CLUSTER.lock().await;
    let mut nodes = Vec::new();
    for endpoint in [Endpoint::First, Endpoint::Second, Endpoint::Third] {
        let session = {
            let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
            culprit_yugabyte_provider::native_test_connector(&spec(endpoint, "yugabyte"), owner)
        }
        .unwrap()
        .connect_observed(COLLECTOR)
        .await
        .unwrap();
        session
            .fixture_client()
            .batch_execute(&tagged("SET default_transaction_read_only=off; SELECT pg_stat_statements_reset()"))
            .await
            .unwrap();
        nodes.push(session);
    }
    let monitor = reader(Endpoint::First).await;
    let inventory = native::read_nodes(&monitor).await.unwrap();
    assert_eq!(inventory.len(), 3);
    let mut ids = BTreeSet::new();
    for (i, node) in nodes.iter().enumerate() {
        for _ in 0..=i {
            node.fixture_client().simple_query(WORK).await.unwrap();
        }
        let row = query_one(node.fixture_client(), "SELECT queryid::text AS id,calls::text AS calls FROM pg_stat_statements WHERE query LIKE '%native-cluster-workload%' AND query NOT LIKE '%/* culprit */%'").await.unwrap().unwrap();
        assert_eq!(row.string("calls").parse::<usize>().unwrap(), i + 1);
        ids.insert(row.string("id"));
    }
    assert_eq!(ids.len(), 1, "identical database/role SQL must have one native query identity");
    let id = ids.first().unwrap();
    let whole_cluster = native::read_probe(monitor.fixture_client()).await.unwrap().has_global_views;
    if whole_cluster {
        the_cluster_counts_as_one(&monitor, &nodes[1], id, &inventory).await;
    } else {
        each_node_counts_for_itself(&nodes, id, &inventory).await;
    }
    let resources = whole("the resources", async || {
        let seen = native::read_resources(&monitor, 1000).await.unwrap();
        if seen.partial { Err(format!("{seen:?}")) } else { Ok(seen) }
    })
    .await;
    assert_eq!(resources.nodes_expected, Some(3));
    assert_eq!(resources.nodes.iter().map(|n| n.node.clone()).collect::<BTreeSet<_>>(), inventory);
    assert!(resources.nodes.iter().all(|n| n.available));
    a_pooled_worker_is_no_client(whole_cluster).await;
}

/// The three nodes have run the statement once, twice and three times.
async fn the_cluster_counts_as_one(
    monitor: &culprit_pgwire::ObservedSession,
    second: &culprit_pgwire::ObservedSession,
    id: &str,
    inventory: &BTreeSet<String>,
) {
    let before = workload(monitor).await;
    assert_eq!(before.queries.iter().find(|q| q.id == id).unwrap().executions, 6.0);
    let epochs = before.counter_set.as_ref().unwrap();
    assert_eq!(epochs.scope, CounterScope::Cluster);
    assert_eq!(epochs.members.keys().cloned().collect::<BTreeSet<_>>(), *inventory);
    assert!(epochs.epochs_known());
    assert!(before.window_start.is_none(), "independent reset dates are not one common history window");
    assert_eq!(workload(monitor).await.counter_set, before.counter_set);
    second.fixture_client().batch_execute(&tagged("SELECT pg_stat_statements_reset()")).await.unwrap();
    second.fixture_client().simple_query(WORK).await.unwrap();
    let after = workload(monitor).await;
    let later = after.counter_set.as_ref().unwrap();
    assert!(later.epochs_known());
    assert_eq!(epochs.members.keys().collect::<Vec<_>>(), later.members.keys().collect::<Vec<_>>());
    assert_eq!(epochs.members.iter().filter(|(node, at)| later.members.get(*node) != Some(*at)).count(), 1);
    assert_eq!(after.queries.iter().find(|q| q.id == id).unwrap().executions, 5.0);
    let identity = culprit_model::identity::DatabaseIdentity::server(
        engine_ids::YUGABYTE,
        "culprit_cluster",
        "127.0.0.1",
        Endpoint::First.port(),
        None,
    );
    let measurement = |w: &YugabyteWorkload| {
        culprit_model::time::MeasurementContext::workload(identity.clone(), w, w.window_end.as_deref().unwrap(), None)
    };
    assert_eq!(
        measurement(&before).counter_transition(&measurement(&after)),
        culprit_model::time::CounterTransition::Reset
    );
}

/// A release without views of the whole cluster. Each node knows its own work, and a reset on one changes no other.
async fn each_node_counts_for_itself(
    nodes: &[culprit_pgwire::ObservedSession],
    id: &str,
    inventory: &BTreeSet<String>,
) {
    for node in nodes {
        // The server writes down once a second what its sessions do. A node with the connection manager is only named by that.
        node.fixture_client().simple_query("SELECT pg_sleep(1.2)").await.unwrap();
    }
    let mut earlier = vec![];
    for expected in [[1.0, 2.0, 3.0], [1.0, 1.0, 3.0]] {
        let mut counted = vec![];
        for (node, executions) in nodes.iter().zip(expected) {
            let own = workload(node).await;
            assert_eq!(own.queries.iter().find(|q| q.id == id).unwrap().executions, executions);
            let epochs = own.counter_set.unwrap();
            assert_eq!(epochs.scope, CounterScope::Node);
            assert!(epochs.epochs_known(), "{epochs:?}");
            counted.push(epochs.members);
        }
        let named: Vec<_> = counted.iter().flat_map(|members| members.keys().cloned()).collect();
        assert_eq!(named, [Endpoint::First, Endpoint::Second, Endpoint::Third].map(Endpoint::node));
        assert_eq!(named.into_iter().collect::<BTreeSet<_>>(), *inventory);
        if !earlier.is_empty() {
            let same: Vec<_> = earlier.iter().zip(&counted).map(|(before, after)| before == after).collect();
            assert_eq!(same, [true, false, true]);
        }
        earlier = counted;
        nodes[1].fixture_client().batch_execute(&tagged("SELECT pg_stat_statements_reset()")).await.unwrap();
        nodes[1].fixture_client().simple_query(WORK).await.unwrap();
    }
}

/// A pooled physical backend must never be signaled or planned as a logical client.
async fn a_pooled_worker_is_no_client(whole_cluster: bool) {
    let roster = culprit_portable_roster::builtin_roster();
    let pool = {
        let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
        culprit_yugabyte_provider::native_test_connector(&spec(Endpoint::Pool, "culprit_cluster_app"), owner)
    }
    .unwrap()
    .connect_unsettled_for_test(INTERACTIVE)
    .await
    .unwrap();
    pool.batch_execute(&tagged(
        "SET application_name='culprit_cluster_pooled_client'; SET default_transaction_read_only=off; SET statement_timeout=0"
    )).await.unwrap();
    // Keep the owned command active until both observations finish. A four-second sleep could end between the
    // global activity lookup and progress lookup. No COPY rows are sent; the enclosing observation has a deadline.
    let copy =
        pool.copy_in::<_, &'static [u8]>(&tagged("COPY public.cluster_probe(id,payload) FROM STDIN")).await.unwrap();
    tokio::pin!(copy);
    // Only the views of the whole cluster show the worker of another node.
    let observer = if whole_cluster { Endpoint::First } else { Endpoint::Third };
    let provider = YugabyteProvider::new(&spec(observer, "culprit_cluster_monitor")).unwrap();
    let observed = tokio::time::timeout(POOLED_OBSERVATION_BUDGET, async {
        let mut found = None;
        for _ in 0..40 {
            let live = whole::sessions(&provider).await?;
            if let Some(session) = live
                .sessions
                .into_iter()
                .find(|s| s.application.as_deref() == Some("culprit_cluster_pooled_client") && s.state == "active")
            {
                found = Some(session);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let session =
            found.ok_or_else(|| Error::internal("the pooled application backend was not visible to the monitor"))?;
        let progress =
            whole("the progress of a pooled worker", async || match provider.query_progress(&session.id, true).await {
                Ok(seen) if seen.running.is_none() => {
                    Err(format!("{:?}", seen.note.as_ref().map(|note| note.as_str())))
                }
                seen => Ok(seen),
            })
            .await?;
        // Connect directly to that same node, so a wrong-node guard cannot hide a missing worker guard.
        let local = YugabyteProvider::new(&spec(Endpoint::Third, "yugabyte")).unwrap();
        let local_live = whole::sessions(&local).await?;
        let worker = local_live
            .sessions
            .iter()
            .find(|row| row.id == session.id)
            .ok_or_else(|| Error::internal("pooled worker missing on its own node"))?;
        assert!(session.action_target.is_none());
        assert!(worker.action_target.is_none(), "a local pooled worker cannot become a logical-client action target");
        Ok::<_, Error>(progress)
    })
    .await;
    let copied = tokio::time::timeout(POOLED_OBSERVATION_BUDGET, copy.as_mut().finish()).await;
    let progress = observed.expect("pooled worker observation exceeded its budget").unwrap();
    assert!(
        progress.running == Some(true) && progress.plan.is_none() && progress.phase.is_none(),
        "running={:?}, state={:?}, phase={:?}, note={:?}",
        progress.running,
        progress.state,
        progress.phase,
        progress.note
    );
    assert!(progress.note.as_deref().unwrap().contains("reusable Connection Manager worker"));
    assert_eq!(
        copied.expect("pooled COPY completion exceeded its budget").unwrap(),
        0,
        "observing a pooled worker must leave its empty COPY intact"
    );
    assert!(query_one(&pool, "SELECT 1 AS still_connected").await.unwrap().is_some());
    let snapshot = whole("a scan", async || {
        let seen = provider
            .acquire_snapshot("cluster-verification", &SnapshotOptions { plans: 0, ..Default::default() })
            .await
            .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
            .unwrap();
        let counters = seen.workload.as_ref().and_then(|workload| workload.counter_set.as_ref());
        let is_whole = counters.is_some_and(|nodes| nodes.complete)
            && seen.server.has(Capability::IndexUsage) == whole_cluster
            && !activity_history(&seen).is_some_and(|history| history.period.partial)
            && !termination_history(&seen).is_some_and(|history| history.partial);
        if is_whole {
            return Ok(seen);
        }
        let lacks: Vec<_> = seen.sources.iter().filter(|source| source.state != SourceState::Complete).collect();
        Err(format!("{lacks:#?}"))
    })
    .await;
    assert_eq!(snapshot.server.engine, engine_ids::YUGABYTE);
    assert!(snapshot.server.database_size_bytes.is_none());
    assert!(snapshot.tables.iter().all(|t| t.dead_rows.is_none() && t.xid_age.is_none()));
    let nodes = if whole_cluster { 3 } else { 1 };
    assert_eq!(snapshot.workload.as_ref().unwrap().counter_set.as_ref().unwrap().members.len(), nodes);
    super::assert_index_usage(&snapshot.server, whole_cluster);
    assert!(snapshot.indexes.iter().all(|i| i.reads.is_some() == whole_cluster && i.counters_since.is_none()));
    let never = t!("provider.yugabyte.coverage.no_global_views");
    assert_eq!(snapshot.notes.iter().any(|note| note.message.text() == never), !whole_cluster);
    assert!(activity_history(&snapshot).is_some_and(|h| !h.period.partial && h.period.nodes.len() == nodes));
    assert!(termination_history(&snapshot).is_some_and(|h| !h.partial && h.nodes.len() == nodes));
}

/// What Culprit tells a person to run. Another node can have a session with the same process ID.
#[tokio::test]
#[ignore = "requires the seeded disposable three-node cluster and CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_advice_to_end_a_session_ends_it_only_on_its_own_node() {
    let _fixture = CLUSTER.lock().await;
    let connect = async |endpoint| {
        let connector = culprit_yugabyte_provider::native_test_connector(&spec(endpoint, "yugabyte"), fixture_owner());
        let client = connector.unwrap().connect_unsettled_for_test(INTERACTIVE).await.unwrap();
        client.batch_execute(&tagged("SET application_name='culprit_cluster_ended'")).await.unwrap();
        client
    };
    let run = async |client: &tokio_postgres::Client, session: String| {
        let owner = fixture_owner();
        let advice = owner.dialect().end_session_advice(&session).unwrap();
        let sql = advice.render(AdviceDisclosure::Granted, owner.dialect(), owner.grammar()).unwrap();
        query_one(client, sql.trim_end_matches(';')).await.unwrap().is_some()
    };
    let other = super::own_session(&connect(Endpoint::First).await).await;
    // Behind the connection manager the port of the server isn't the one in the cluster's list.
    for (server, asked) in [(Endpoint::Second, Endpoint::Second), (Endpoint::Third, Endpoint::Pool)] {
        let ended = connect(server).await;
        let [node, pid, started] = super::own_session(&ended).await;
        let asked = connect(asked).await;
        assert!(!run(&asked, other.join("/")).await, "{server:?} doesn't run this process");
        // The same process on the same node, but the session names another one.
        assert!(!run(&asked, format!("{}/{pid}/{started}", other[0])).await, "{server:?} isn't this node");
        assert!(ended.simple_query("SELECT 1").await.is_ok(), "{server:?}");
        assert!(run(&asked, format!("{node}/{pid}/{started}")).await, "{server:?}");
        assert!(ended.simple_query("SELECT 1").await.is_err(), "its own node ends it: {server:?}");
    }
}

pub(super) fn docker() -> culprit_process::fixture::Fixture {
    // The smoke harness may select a disposable daemon via its Docker context.
    let mut command = culprit_process::fixture::Fixture::program("docker");
    for key in ["DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_TLS"]
    {
        if let Some(value) = std::env::var_os(key) {
            command = command.env(key, value);
        }
    }
    command
}

struct PausedNode(String);

impl Drop for PausedNode {
    fn drop(&mut self) {
        // Resume this fixture even if an assertion unwinds. Never select containers by a loose name prefix.
        let result = docker().args(["unpause", &self.0]).output();
        if !result.is_ok_and(|r| r.status.success()) {
            eprintln!("Could not resume owned YugabyteDB fixture {}", self.0);
        }
    }
}

/// The container of this service in the fixture that belongs to this run.
pub(super) fn container(service: &str) -> String {
    let project = std::env::var("CULPRIT_YSQL_CLUSTER_PROJECT").unwrap_or_else(|_| "culprit-yugabyte-cluster".into());
    let mut command = docker().args([
        "ps",
        "--filter",
        &format!("label=com.docker.compose.project={project}"),
        "--filter",
        &format!("label=com.docker.compose.service={service}"),
        "--filter",
        "label=dev.culprit.fixture=yugabyte-cluster",
        "--format",
        "{{.ID}}",
    ]);
    if let Ok(owner) = std::env::var("CULPRIT_YSQL_CLUSTER_OWNER") {
        command = command.args(["--filter", &format!("label=dev.culprit.smoke={owner}")]);
    }
    let result = command.output().unwrap();
    assert!(result.status.success());
    let id = String::from_utf8(result.stdout).unwrap().trim().to_string();
    assert!(id.len() >= 12 && id.bytes().all(|b| b.is_ascii_hexdigit()), "exactly one owned fixture must match");
    id
}

fn pause_fixture_node() -> PausedNode {
    let guard = PausedNode(container("yb3"));
    assert!(docker().args(["pause", &guard.0]).output().unwrap().status.success());
    guard
}

#[tokio::test]
#[ignore = "pauses only the labelled disposable cluster node; requires CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_single_session_progress_does_not_contact_an_unrelated_failed_node() {
    let roster = culprit_portable_roster::builtin_roster();
    let _fixture = CLUSTER.lock().await;
    let monitor = reader(Endpoint::First).await;
    let active = {
        let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
        culprit_yugabyte_provider::native_test_connector(&spec(Endpoint::First, "culprit_cluster_app"), owner)
    }
    .unwrap()
    .connect_unsettled_for_test(INTERACTIVE)
    .await
    .unwrap();
    let own = super::own_session(&active).await;
    let id = own.join("/");
    active.batch_execute(&tagged("SET default_transaction_read_only=off")).await.unwrap();
    active.batch_execute(&tagged("CREATE TEMP TABLE culprit_prune_probe(id int)")).await.unwrap();
    let paused = pause_fixture_node();
    // The frozen node gives a warning to every read that asks it, so a read that doesn't leave it out is never whole.
    let observed = async || {
        let before = monitor.notices();
        let (progress, _) = native::read_session_progress(&monitor, &id, false).await.unwrap();
        match monitor.notices() - before {
            0 => Ok(progress),
            warnings => Err(format!("{warnings} warnings")),
        }
    };
    let sql = tagged("SELECT pg_sleep(4)");
    let progress = whole("the node of one session", async || {
        let observe = async {
            super::until_it_sleeps(monitor.fixture_client(), &own[1]).await;
            observed().await
        };
        let (done, seen) = tokio::join!(active.batch_execute(&sql), observe);
        done.unwrap();
        seen
    })
    .await;
    assert_eq!(progress.running, Some(true));
    // Check the command-progress view's own UUID predicate as well as its current-activity identity subquery.
    // No rows are written; holding COPY open provides a stable command phase without a timing-dependent DDL.
    let copy = active.copy_in::<_, &'static [u8]>(&tagged("COPY culprit_prune_probe FROM STDIN")).await.unwrap();
    tokio::pin!(copy);
    let progress = whole("the node of one COPY", observed).await;
    assert!(progress.phase.as_deref().is_some_and(|p| p.starts_with("COPY FROM PIPE: IN PROGRESS")));
    assert_eq!(copy.as_mut().finish().await.unwrap(), 0);
    drop(paused);
}

/// A release without views of the whole cluster never asked that node, so nothing that the others say is incomplete.
#[tokio::test]
#[ignore = "pauses only the labelled disposable cluster node; requires CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_skipped_node_withdraws_complete_counters_and_marks_native_history_partial() {
    let roster = culprit_portable_roster::builtin_roster();
    let _fixture = CLUSTER.lock().await;
    // The second node waits only one second for another one.
    let monitor = reader(Endpoint::Second).await;
    assert_eq!(native::read_nodes(&monitor).await.unwrap().len(), 3);
    let connected = {
        let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
        culprit_yugabyte_provider::native_test_connector(&spec(Endpoint::Second, "yugabyte"), owner)
    }
    .unwrap()
    .connect_unsettled_for_test(INTERACTIVE)
    .await
    .unwrap();
    connected.simple_query(WORK).await.unwrap();
    let healthy = workload(&monitor).await;
    assert!(healthy.counter_set.as_ref().unwrap().epochs_known());
    let provider = YugabyteProvider::new(&spec(Endpoint::First, "culprit_cluster_monitor")).unwrap();
    let _snapshot = provider
        .acquire_snapshot("cluster-failure-verification", &SnapshotOptions { plans: 0, ..Default::default() })
        .await
        .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
        .unwrap();
    let paused = pause_fixture_node();
    let observed = native::substep_deadline(std::time::Duration::from_secs(45), async {
        let began = std::time::Instant::now();
        let before = monitor.notices();
        let p = native::read_probe(monitor.fixture_client()).await?;
        let mut coverage = Coverage::default();
        let mut workload =
            native::read_workload(&mut BorrowedRead::new(&monitor), &p, 100, &mut coverage, fixture_owner().spec())
                .await
                .unwrap();
        eprintln!("Cluster failure workload read: {:?}", began.elapsed());
        let asked = p.has_global_views;
        assert_eq!(workload.counter_set.as_ref().unwrap().complete, !asked);
        assert_eq!(workload.counter_set.as_ref().unwrap().epochs_known(), !asked);
        assert_eq!(workload.window_start.is_none() && workload.window_hours.is_none(), asked);
        assert_eq!(monitor.notices() > before, asked, "the native skipped-node WARNING must reach the reader");
        let ended = |coverage: &Coverage, source: &str, state: SourceState| {
            coverage.outcomes().iter().any(|outcome| outcome.source == source && outcome.state == state)
        };
        assert_eq!(ended(&coverage, sources::WORKLOAD.name, SourceState::Partial), asked);
        let mut indexes = native::read_indexes(&mut BorrowedQuery(monitor.fixture_client())).await?.rows;
        let (population, _) =
            native::read_index_usage(&mut BorrowedRead::new(&monitor), &p, &[], &mut indexes, &mut coverage).await;
        let (counted, state) = if asked {
            (IndexPopulation::Unqualified, SourceState::Partial)
        } else {
            (IndexPopulation::LocalMember, SourceState::Unavailable)
        };
        assert_eq!(population, counted);
        assert!(indexes.iter().all(|i| i.reads.is_none()));
        assert!(ended(&coverage, sources::INDEX_USAGE.name, state));
        let options = SnapshotOptions { plans: 0, ..Default::default() }.with_window_minutes(60).unwrap();
        let activity = native::read_activity_history(&monitor, &p, &options, 10_000).await?;
        eprintln!("Cluster failure activity read: {:?}", began.elapsed());
        assert_eq!(activity.period.partial, asked);
        let terminations = native::read_terminations(&monitor, &p, &options, 1000).await?;
        eprintln!("Cluster failure termination read: {:?}", began.elapsed());
        assert_eq!(terminations.partial, asked);
        native::collect_plan_history(&mut BorrowedRead::new(&monitor), &p, &mut workload, &mut coverage).await;
        eprintln!("Cluster failure plan-history read: {:?}", began.elapsed());
        assert_eq!(ended(&coverage, sources::PLAN_HISTORY.name, SourceState::Partial), asked);
        let resources = native::read_resources(&monitor, 1000).await?;
        eprintln!("Cluster failure resource read: {:?}", began.elapsed());
        assert!(resources.partial);
        assert!(resources.nodes.iter().any(|n| !n.available));
        Ok::<_, culprit_model::error::Error>(())
    })
    .await;
    drop(paused);
    observed.unwrap();
    let restored = workload(&reader(Endpoint::Second).await).await;
    assert!(restored.counter_set.as_ref().unwrap().epochs_known());
}

fn fixture_owner() -> Engine {
    culprit_portable_roster::builtin_roster().require(&engine_ids::YUGABYTE).unwrap()
}
#[tokio::test]
#[ignore = "requires the seeded disposable three-node cluster and CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_cluster_telemetry_keeps_node_captures_in_distinct_namespaces() {
    use crate::{TelemetryProvider, TelemetryRequest};
    use culprit_core::telemetry::*;
    use culprit_protocol::SourceShutdown;
    let _fixture = CLUSTER.lock().await;
    let mut sources = Vec::new();
    for endpoint in [Endpoint::First, Endpoint::Second] {
        let provider =
            super::YugabyteBinding::bind(YugabyteProvider::new(&spec(endpoint, "culprit_cluster_monitor")).unwrap());
        for dataset in [SnapshotDataset::Settings, SnapshotDataset::RetainedPlans] {
            let request = CollectionRequest {
                subject: culprit_protocol::CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(dataset),
                budget: Default::default(),
            };
            let mut source = provider.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
            assert_eq!(source.query_count(), 0);
            let initial = source.describe().await.unwrap();
            let mut cursor = None;
            loop {
                let CollectionRead::Page { records, next_cursor } =
                    source.read_page(dataset.stream(), cursor.as_deref()).await.unwrap()
                else {
                    panic!()
                };
                assert!(records.iter().all(TelemetryRecord::is_valid));
                cursor = next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
            let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
            assert!(completed.observation.covers_request());
            if dataset == SnapshotDataset::Settings {
                sources.push((completed.logical_source_id().unwrap(), completed.captured_range().unwrap().scope_id));
            } else {
                let templates = serde_json::to_string(&source.read_metrics()).unwrap();
                assert!(templates.contains("yb_pg_stat_plans"));
                assert!(
                    !templates.contains("gv$yb_pg_stat_plans"),
                    "node-local exports must not relabel cluster cache rows"
                );
            }
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
    assert_ne!(sources[0].0, sources[1].0);
    assert_ne!(sources[0].1, sources[1].1);
}
