//! Holds many sessions, for a measurement that needs more of them than `sqlcmd` can open.
//!
//! `mssql_workload sessions APPLICATION COUNT idle|once|loop SQL` opens COUNT sessions. Each sends SQL once and stays open
//! (`idle`, `once`) or sends it until the end (`loop`). A line `GO` separates batches, as in `sqlcmd`. `@n` in the SQL
//! becomes the number of the session, `@i` of the repetition. It prints `ready` when all are open, ends when its input
//! ends, and then prints how often the server answered and how often it refused a statement.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tiberius::Config;
use tokio::task::JoinSet;

#[derive(Default)]
struct Counts {
    opened: AtomicU64,
    answered: AtomicU64,
    refused: AtomicU64,
}

async fn session(config: Config, sql: String, number: u64, repeats: bool, counts: Arc<Counts>) {
    // A server with hundreds of waiting sessions refuses some logins, so a refused one is tried again.
    let mut client = loop {
        match super::connect(config.clone()).await {
            Ok(client) => break client,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200)).await,
        }
    };
    counts.opened.fetch_add(1, Ordering::Relaxed);
    let mut repetition = 0u64;
    loop {
        let sql = sql.replace("@n", &number.to_string()).replace("@i", &repetition.to_string());
        for batch in sql.split("\nGO\n") {
            let answer = async { client.simple_query(batch).await?.into_results().await }.await;
            // A refusal is part of a busy server: a deadlock, or a grant that took too long.
            let count = if answer.is_ok() { &counts.answered } else { &counts.refused };
            count.fetch_add(1, Ordering::Relaxed);
        }
        if !repeats {
            std::future::pending::<()>().await;
        }
        repetition += 1;
    }
}

pub async fn hold(mut config: Config, application: &str, count: u64, repeats: bool, sql: &str) {
    config.application_name(application);
    let counts = Arc::new(Counts::default());
    let wait_for = async |opened| {
        while counts.opened.load(Ordering::Relaxed) < opened {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    let mut sessions = JoinSet::new();
    for number in 0..count {
        sessions.spawn(session(config.clone(), sql.to_owned(), number, repeats, counts.clone()));
        // The server accepts a limited number of logins at a time.
        wait_for(number.saturating_sub(16)).await;
    }
    wait_for(count).await;
    println!("ready");
    // The sessions go on in the threads of the runtime.
    std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("input");
    println!("{} {}", counts.answered.load(Ordering::Relaxed), counts.refused.load(Ordering::Relaxed));
    std::process::exit(0);
}
