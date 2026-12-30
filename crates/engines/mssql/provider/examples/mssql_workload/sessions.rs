//! Holds many sessions, for a measurement that needs more of them than `sqlcmd` can open.
//!
//! `mssql_workload sessions APPLICATION COUNT idle|once|loop SQL` opens COUNT sessions. Each sends SQL once and stays open
//! (`idle`, `once`) or sends it until the end (`loop`). A line `GO` separates batches, as in `sqlcmd`. `@n` in the SQL
//! becomes the number of the session, `@i` of the repetition. It prints `ready` when all are open, ends when its input
//! ends, and then prints how often the server answered and how often it refused a statement. The first refusal says why.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;
use tiberius::Config;
use tokio::task::JoinSet;

const RETRY_DELAY: Duration = Duration::from_millis(200);

#[derive(Default)]
struct Counts {
    opened: AtomicU64,
    refused_logins: AtomicU64,
    answered: AtomicU64,
    refused: AtomicU64,
}

impl Counts {
    async fn record(&self, answered: bool) {
        if answered {
            self.answered.fetch_add(1, Ordering::Relaxed);
        } else {
            // A full log or a closed connection can refuse the next batch immediately.
            // Let the server recover without spinning on the machine driving the test.
            self.refused.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(RETRY_DELAY).await;
        }
    }
}

async fn session(config: Config, application: String, sql: String, number: u64, repeats: bool, counts: Arc<Counts>) {
    // A server with hundreds of waiting sessions refuses some logins, so a refused one is tried again.
    let mut client = loop {
        match super::connect(config.clone()).await {
            Ok(client) => break client,
            Err(error) => {
                if counts.refused_logins.fetch_add(1, Ordering::Relaxed) == 0 {
                    eprintln!("a refused login: {error}");
                }
                tokio::time::sleep(RETRY_DELAY).await;
            }
        }
    };
    counts.opened.fetch_add(1, Ordering::Relaxed);
    let mut repetition = 0u64;
    loop {
        let sql = sql.replace("@n", &number.to_string()).replace("@i", &repetition.to_string());
        for batch in sql.split("\nGO\n") {
            let answer = async { client.simple_query(batch).await?.into_results().await }.await;
            // One is enough: the others mostly say the same, and a full log refuses thousands.
            if let Err(error) = &answer
                && counts.refused.load(Ordering::Relaxed) == 0
            {
                eprintln!("{application}: a refused statement: {error}");
            }
            counts.record(answer.is_ok()).await;
        }
        if !repeats {
            std::future::pending::<()>().await;
        }
        repetition += 1;
    }
}

pub async fn hold(mut config: Config, application: &str, count: u64, repeats: bool, sql: &str) {
    config.application_name(application);
    // Many of them wait for a lock until the end. Without this the driver stops listening after 30 seconds and calls that a
    // refused statement, while the server goes on with it.
    config.command_timeout(None);
    let counts = Arc::new(Counts::default());
    let wait_for = async |opened| {
        while counts.opened.load(Ordering::Relaxed) < opened {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let mut sessions = JoinSet::new();
    for number in 0..count {
        sessions.spawn(session(
            config.clone(),
            application.to_owned(),
            sql.to_owned(),
            number,
            repeats,
            counts.clone(),
        ));
        // The server accepts a limited number of logins at a time.
        wait_for(number.saturating_sub(16)).await;
    }
    wait_for(count).await;
    let refused = counts.refused_logins.load(Ordering::Relaxed);
    if refused > 0 {
        eprintln!("{application}: the server refused {refused} logins before all {count} sessions were open");
    }
    println!("ready");
    // The sessions go on in the threads of the runtime.
    std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).expect("input");
    println!("{} {}", counts.answered.load(Ordering::Relaxed), counts.refused.load(Ordering::Relaxed));
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn only_a_refused_batch_holds_back_the_next_attempt() {
        let counts = Counts::default();
        let start = tokio::time::Instant::now();
        counts.record(true).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        for refusal in 1..=2 {
            let before = tokio::time::Instant::now();
            counts.record(false).await;
            assert!(before.elapsed() >= RETRY_DELAY);
            assert_eq!(counts.refused.load(Ordering::Relaxed), refusal);
        }
        assert_eq!(counts.answered.load(Ordering::Relaxed), 1);
    }
}
