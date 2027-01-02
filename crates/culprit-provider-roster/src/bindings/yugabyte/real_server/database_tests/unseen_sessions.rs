//! Live, read by logins that may not see what the sessions of others do.
use super::*;
use culprit_core::LiveState;
use culprit_model::{reports::dashboard::Tile, waits::WaitSample};
use culprit_protocol::blocking::HeadKind;
use std::time::Duration;
use tokio_postgres::Client;

const TAKE: &str = "UPDATE public.orders SET total=total WHERE id=42";

async fn administrator(application: &str) -> Client {
    let provider = YugabyteProvider::new(&local_spec()).unwrap();
    let client = provider.fixture_connector().connect_unsettled_for_test(INTERACTIVE).await.unwrap();
    for sql in ["SET default_transaction_read_only=off".into(), format!("SET application_name='{application}'")] {
        client.batch_execute(&tagged(&sql)).await.unwrap();
    }
    client
}

async fn live_of(login: &str) -> LiveState {
    let provider = YugabyteProvider::new(&ConnectionSpec { user: Some(login.into()), ..local_spec() }).unwrap();
    let mut live = crate::yugabyte::interactive::bind_sessions(provider.engine(), provider.live().await.unwrap());
    live.finish_read(provider.engine().spec());
    live
}

/// What `culprit waits --now` says to this login, and the dashboard about this moment.
async fn sampled_by(login: &str) -> WaitSample {
    let provider = YugabyteProvider::new(&ConnectionSpec { user: Some(login.into()), ..local_spec() }).unwrap();
    provider.wait_sample(1).await.unwrap()
}

fn right_now(live: &LiveState) -> Tile {
    culprit_core::analysis::dashboard::now(&culprit_yugabyte_portable::PROFILE, live)
}

/// The statements that Live shows somebody who can't see everything, as an administrator copies them.
fn grants(live: &LiveState) -> Vec<String> {
    let notes = live.all_notes().map(|note| note.as_str());
    notes.filter_map(|note| note.find("GRANT ").map(|at| note[at..].to_owned())).collect()
}

/// The transactions of both are somebody else's. `yb_db_admin` shows their locks, and only `pg_read_all_stats` what they do.
#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_says_which_rights_are_missing_and_names_a_wait_between_two_others() {
    let _fixture = LIVE.lock().await;
    let admin = administrator("prepares").await;
    let (holder, waiter) = (administrator("orders-api").await, administrator("invoices").await);
    let logins = ["stranger", "sees_locks", "sees_everything"].map(|name| format!("culprit_live_{name}"));
    let [stranger, sees_locks, sees_everything] = &logins;
    for login in &logins {
        admin.batch_execute(&tagged(&format!("CREATE ROLE {login} LOGIN"))).await.unwrap();
    }
    let before = live_of(sees_everything).await;
    let sampled = sampled_by(sees_everything).await;
    let (printed, locks) = (grants(&before), grants(&live_of(sees_locks).await));
    let mut granted = vec![];
    for sql in printed.iter().chain(locks.iter().filter(|sql| sql.contains("yb_db_admin"))) {
        granted.push(admin.batch_execute(&tagged(sql)).await.is_ok());
    }

    // A change of the rights ends the transactions that are open, so these begin after it.
    holder.batch_execute(&tagged(&format!("BEGIN;{TAKE}"))).await.unwrap();
    let waiting = tokio::spawn(async move {
        let _ = waiter.batch_execute(&tagged(&format!("BEGIN;{TAKE}"))).await;
        waiter.batch_execute(&tagged("ROLLBACK")).await
    });
    // The list of locks follows the heartbeats of the transactions.
    let mut named = live_of(sees_locks).await;
    for _ in 0..50 {
        if named.blocking.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        named = live_of(sees_locks).await;
    }
    let (blind, everything) = (live_of(stranger).await, live_of(sees_everything).await);
    let (busy, unseen) = (sampled_by(sees_everything).await, sampled_by(stranger).await);
    holder.batch_execute(&tagged("ROLLBACK")).await.unwrap();
    waiting.await.unwrap().unwrap();
    for login in &logins {
        admin.batch_execute(&tagged(&format!("DROP ROLE {login}"))).await.unwrap();
    }

    let both = ["pg_read_all_stats", "yb_db_admin"].map(|right| format!("GRANT {right} TO {sees_everything};"));
    assert_eq!(printed, both, "{:#?}", before.notes);
    assert_eq!(granted, [true; 3], "each statement runs as it is shown");
    assert!(blind.blocking.is_none() && blind.blocking_incomplete() && grants(&blind).len() == 2, "{blind:#?}");

    let chain = &named.blocking.as_ref().expect("the server lists this wait").chains[0];
    assert_eq!((chain.head_kind, chain.waiters), (HeadKind::Unknown, 1));
    assert!(chain.headline.contains("application orders-api and login yugabyte"), "{}", chain.headline);
    let waiter = named.sessions.iter().find(|session| session.application.as_deref() == Some("invoices")).unwrap();
    assert_eq!((waiter.blocked_by.as_ref(), waiter.waiting_on_lock), (Some(&chain.head), Some(true)));
    assert!(waiter.wait_ms.is_some() && waiter.state == culprit_model::profile::UNKNOWN_SESSION_STATE);
    assert_eq!(grants(&named), [format!("GRANT pg_read_all_stats TO {sees_locks};")]);

    let chain = &everything.blocking.as_ref().expect("the server lists this wait").chains[0];
    assert_eq!(chain.head_kind, HeadKind::IdleInTransaction);
    assert_eq!(grants(&everything), Vec::<String>::new());

    // A login that can't see who runs something never reads that nothing runs or that the database is idle.
    let quiet = culprit_model::t!("view.dashboard.now.quiet");
    for live in [&before, &blind] {
        let now = right_now(live);
        assert!(now.takeaway != quiet && now.detail.is_some_and(|detail| detail.contains("pg_read_all_stats")));
    }
    assert!(right_now(&everything).detail.is_some_and(|detail| !detail.contains("GRANT")));
    let notes = |sample: &WaitSample| sample.notes.iter().map(|note| note.as_str()).collect::<Vec<_>>().join(" ");
    for hidden in [&sampled, &unseen] {
        assert!(
            hidden.active_sessions.is_none() && notes(hidden).contains("GRANT pg_read_all_stats TO"),
            "{hidden:#?}"
        );
    }
    assert!(busy.active_sessions.is_some_and(|busy| busy > 0.0) && !notes(&busy).contains("GRANT"), "{busy:#?}");
}
