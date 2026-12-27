//! How often a read that is cut off ends without the server's confirmation, and how long the confirmation takes. What
//! makes the reads slow runs outside this program: an open change, busy workers, a killed session.
use super::*;
use culprit_model::NativeActivityIdentity;
use culprit_mssql_knowledge::statement_texts::{WantedText, statement_texts};
use culprit_protocol::activity::CodeIdentity;

fn wanted(entry: &serde_json::Value) -> WantedText {
    let text = |name: &str| entry[name].as_str().unwrap();
    if entry["session"].is_string() {
        let session = NativeActivityIdentity { id: text("session").into(), generation: text("login").into() };
        return WantedText::last_batch(&session, text("began"), text("ended"), 8192).unwrap();
    }
    let begins = entry["begin"].as_u64().map(|begin| begin as u32);
    let ends = entry["end"].as_i64().unwrap_or(-1) as i32;
    let statement = culprit_mssql_knowledge::request_work::mssql_request_statement_identity(
        text("handle"),
        begins.unwrap_or_default(),
        ends,
        entry["database"].as_u64().unwrap() as u32,
    );
    match begins {
        Some(_) => WantedText::statement(&statement.unwrap(), 8192).unwrap(),
        None => WantedText::batch(&CodeIdentity::new(statement.unwrap()), 8192).unwrap(),
    }
}

/// `CULPRIT_STOP_INPUT` is a file: a list of texts to ask for in one read, or of statements with a name to send one by one.
#[tokio::test]
#[ignore = "measures a disposable loopback SQL Server while other programs make its reads slow"]
async fn a_stopped_read_says_how_it_ended() {
    let number = |name: &str, otherwise: u32| std::env::var(name).map_or(otherwise, |value| value.parse().unwrap());
    let (tries, limit) = (number("CULPRIT_STOP_TRIES", 20), number("CULPRIT_STOP_MS", 500));
    let (step, pause) = (number("CULPRIT_STOP_STEP", 0), number("CULPRIT_STOP_PAUSE_MS", 0));
    let port = number("CULPRIT_MSSQL_SOURCE_TEST_PORT", 0) as u16;
    let password = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap();
    let database = std::env::var("CULPRIT_STOP_DATABASE").unwrap_or("measured".into());
    let input = std::fs::read(std::env::var("CULPRIT_STOP_INPUT").unwrap()).unwrap();
    let input: Vec<serde_json::Value> = serde_json::from_slice(&input).unwrap();
    let statements = input.iter().filter(|entry| entry["sql"].is_string()).collect::<Vec<_>>();
    let texts = input.iter().filter(|entry| !entry["sql"].is_string()).map(wanted).collect::<Vec<_>>();
    for attempt in 0..tries.max(1) * statements.len().max(1) as u32 {
        // A pool keeps new sessions back after a stop that nobody confirmed.
        let pool = Arc::new(Pool::new(config(port, &database, &password, "culprit"), None));
        let mut reader = ReadSession::new(pool, CollectionBudget::default());
        let opened = Instant::now();
        let session = reader.query("SELECT /* culprit */ CONVERT(bigint,@@SPID) AS id", vec![], 1).await;
        let opened = opened.elapsed().as_millis();
        // The script outside begins to disturb the server once it sees the idle session.
        tokio::time::sleep(Duration::from_millis(pause.into())).await;
        reader.budget.statement_timeout_ms = limit + attempt % tries.max(1) * step;
        let began = Instant::now();
        let (name, answer) = if statements.is_empty() {
            let answer = statement_texts(&mut reader, &texts).await;
            let words = answer.map(|read| {
                let texts = read.texts.iter().map(|text| match &text.text {
                    Ok(text) => text.len().to_string(),
                    Err(reason) => format!("{reason:?}"),
                });
                format!("{} failed {:?}", texts.collect::<Vec<_>>().join(","), read.failed)
            });
            ("texts", words.map_err(|error| format!("{:?}", CollectionStop::from_error(&error))))
        } else {
            let entry = statements[attempt as usize % statements.len()];
            let answer = reader.query(entry["sql"].as_str().unwrap(), vec![], 100_000).await;
            let words = answer.map(|rows| format!("{} rows", rows.len())).map_err(|error| format!("{error:?}"));
            (entry["name"].as_str().unwrap(), words)
        };
        let (read, queries) = (began.elapsed().as_millis(), reader.queries());
        let closing = Instant::now();
        let shutdown = crate::test_support::shutdown_state(reader.close().await);
        let line = serde_json::json!({"attempt": attempt, "name": name,
            "limit": reader.budget.statement_timeout_ms, "opened_ms": opened as u64,
            "opened": session.is_ok(), "read_ms": read as u64, "queries": queries, "answer": answer,
            "shutdown": shutdown, "close_ms": closing.elapsed().as_millis() as u64});
        println!("STOP {line}");
    }
}
