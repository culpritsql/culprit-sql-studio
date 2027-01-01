//! A fourth server beside the three. These tests run last, because the cluster moves work to it and then loses it.
use super::cluster_tests::{
    CLUSTER, Endpoint, container, docker,
    names::{connect, looked_up},
};
use culprit_pgwire_host::query_one;
use culprit_yugabyte_knowledge::own_node;
use std::time::{Duration, Instant};

/// A second server at the address of the first one, with other ports. It ends with this value.
struct Beside(String);

impl Drop for Beside {
    fn drop(&mut self) {
        let ended = docker().args(["exec", &self.0, "bash", "-c", "kill -9 $(cat /tmp/beside.pid)"]).output();
        if !ended.is_ok_and(|ended| ended.status.success()) {
            eprintln!("The server beside the first one still runs in {}", self.0);
        }
    }
}

/// With the flags of the first one, but as a server of its own. The last flag of the same name counts.
const START: &str = r#"
for process in /proc/[0-9]*; do
  if [ "$(cat "$process/comm" 2>/dev/null)" = yb-tserver ]; then first=$process; fi
done
mapfile -d '' -t flags < "$first/cmdline"
mkdir -p /home/yugabyte/beside/logs
"${flags[@]}" --instance_uuid_override=$(tr -d - < /proc/sys/kernel/random/uuid) \
  --fs_data_dirs=/home/yugabyte/beside --log_dir=/home/yugabyte/beside/logs --tmp_dir=/tmp/beside \
  --rpc_bind_addresses=$HOSTNAME:9101 --server_broadcast_addresses=$HOSTNAME:9101 --webserver_port=9001 \
  --pgsql_proxy_bind_address=$HOSTNAME:5435 --pgsql_proxy_webserver_port=13001 --start_cql_proxy=false \
  --start_redis_proxy=false --memory_limit_hard_bytes=536870912 > /tmp/beside.log 2>&1 &
echo $! > /tmp/beside.pid
"#;

fn start_beside() -> Beside {
    let first = Beside(container(Endpoint::Beside.service()));
    let started = docker().args(["exec", &first.0, "bash", "-c", START]).output().unwrap();
    assert!(started.status.success(), "{}", String::from_utf8_lossy(&started.stderr));
    first
}

/// The list of the servers comes from the master, which can know a new one later than its first session does. So this asks
/// from the first answer on.
#[tokio::test]
#[ignore = "starts a fourth server in the disposable cluster; requires CULPRIT_YSQL_CLUSTER_TEST=1"]
async fn live_a_new_server_at_the_address_of_another_one_never_gets_its_name() {
    let _fixture = CLUSTER.lock().await;
    let first = Endpoint::First.node();
    let _beside = start_beside();
    let began = Instant::now();
    let mut answers = vec![];
    while began.elapsed() < Duration::from_secs(90) {
        // It can end a session while it starts. The next one asks again.
        if let Ok(client) = connect(Endpoint::Beside).await {
            while let Ok(said) = looked_up(&client).await {
                let is_known = said.iter().take(2).all(Option::is_some);
                answers.push(said);
                if is_known || began.elapsed() > Duration::from_secs(90) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        if answers.last().is_some_and(|said| said.iter().take(2).all(Option::is_some)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let node = Endpoint::Beside.node();
    let unnamed = answers.iter().filter(|said| said.last().unwrap().is_none()).count();
    println!("{} answers of {node} after {:?}, {unnamed} without a name", answers.len(), began.elapsed());
    assert_ne!(node, first);
    assert!(answers.iter().flatten().flatten().all(|named| *named == node), "{node}: {answers:?}");
    let last = answers.last().expect("the new server answers");
    assert!(last.iter().take(2).all(Option::is_some), "the samples and the list both know it by now: {last:?}");

    // The first one still has its own name, now that the list has two servers at its address.
    let client = connect(Endpoint::First).await.unwrap();
    client.simple_query("SELECT pg_sleep(1.2)").await.unwrap();
    let said = looked_up(&client).await.unwrap();
    assert!(said.iter().flatten().all(|named| *named == first), "{first}: {said:?}");
    assert_eq!(said.last(), Some(&Some(first)));

    // And a server whose list has no entry says nothing instead of a guess.
    let [_, listed, _] = own_node::looked_up();
    let without = listed.replace("pg_catalog.yb_servers()", "(SELECT * FROM pg_catalog.yb_servers() LIMIT 0)");
    assert_ne!(without, listed);
    let row = query_one(&client, &format!("SELECT {without}::text AS node")).await.unwrap().unwrap();
    assert_eq!(row.text("node"), None);
}
