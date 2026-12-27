//! Somebody asks about the log of a database just when it is full. Each question is opened as the installed provider
//! opens it, so the check of the load goes by what the question's own row says.
use super::*;
use crate::read::scripted::{ScanReply, scan_provider};
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::{
    activity::reads::page_server_reads::Availability, query_store::reads::history::fixture, session::SqlServerSession,
    source_read::logical::capture::LogicalRequest, sql_parameter::SqlParameter,
};
use culprit_protocol::CollectionStop;
use culprit_read::NativePagedCapture;
use std::sync::Mutex;

const AZURE: Server = Server::AzureDatabase(Availability::NotApplicable);
const LOCK_DETAILS: &str = "mssql.blocking";
const PARTICIPANT_SQL: &str = "mssql.blocking-statements";
const WHICH_PART_OF_THE_LOG: &str = "mssql.hyperscale-log-components";
const ABOUT_THE_LOG: [&str; 2] = [PARTICIPANT_SQL, WHICH_PART_OF_THE_LOG];
const LOG_WRITES: &str = "avg_log_write_percent";
/// The statement that asks how busy the database is.
const LOAD: &str = "sys.dm_db_resource_stats";

/// What a database says that has little to do, except for these.
fn load(high: &[(&str, f64)]) -> Rec {
    let high: Vec<_> = high.iter().map(|(name, percent)| (*name, Val::Float(*percent))).collect();
    replace(&fixture::pressure(), &high)
}

/// How the question ended, and what the database was sent once it had said how busy it is.
async fn ask(id: &str, load: Vec<Rec>) -> (Result<()>, Vec<String>) {
    let read = row(id);
    let mut answers: Vec<Answer> = vec![(&[LOAD], load)];
    answers.extend(match read.reader() {
        capture_recipes::Reader::Logical(kind) => streamed::logical_answers(AZURE, kind, 1),
        capture_recipes::Reader::BlockingStatements => blocking::statement_answers(AZURE),
        capture_recipes::Reader::Blocking => blocking::answers(AZURE),
        _ => panic!("missing answers for {id}"),
    });
    let server = Arc::new(Mutex::new(AZURE.answering(answers)));
    let asked = server.clone();
    let answer = move |sql: &str, parameters: &[SqlParameter], limit: usize| -> ScanReply {
        let reply = asked.lock().unwrap().query(sql, parameters.to_vec(), limit).now_or_never();
        (reply.expect("a script answers at once"), None)
    };
    let provider = scan_provider(HOST, PORT, Arc::new(answer)).unwrap();
    let budget = CollectionBudget::default();
    let (ended, shutdown) = match read.reader() {
        capture_recipes::Reader::Logical(kind) => {
            let question = LogicalRequest { read: kind, focus: None };
            let mut capture = provider.open_streamed(read, question, &budget, None).unwrap();
            let ended = async {
                capture.describe().await?;
                capture.begin().await?;
                while !capture.next_batch().await?.complete {}
                capture.recheck().await.map(|end| assert!(end.unchanged))
            };
            (ended.await, capture.close().await)
        }
        capture_recipes::Reader::BlockingStatements => {
            let question = blocking::statement_question(AZURE).await;
            let mut capture = provider.open_declared(read, question, &budget, None).unwrap();
            (capture.observe().await.map(drop), capture.close().await)
        }
        capture_recipes::Reader::Blocking => {
            let question = blocking::question(AZURE).await;
            let mut capture = provider.open_declared(read, question, &budget, None).unwrap();
            (capture.observe().await.map(drop), capture.close().await)
        }
        _ => panic!("missing question for {id}"),
    };
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let sent = server.lock().unwrap().sent.clone();
    let check = sent.iter().position(|sql| sql.contains(LOAD)).expect("it asks how busy the database is");
    (ended, sent[check + 1..].to_vec())
}

/// It sends the same as to a database that has little to do.
async fn goes_out(id: &str, high: &[(&str, f64)]) {
    let (ended, usual) = ask(id, vec![load(&[])]).await;
    ended.unwrap();
    assert!(!usual.is_empty(), "{id}");
    let (ended, sent) = ask(id, vec![load(high)]).await;
    ended.unwrap();
    assert_eq!(sent, usual, "{id}: {high:?}");
}

#[tokio::test]
async fn both_questions_about_the_log_go_out_while_it_is_full() {
    for id in ABOUT_THE_LOG {
        goes_out(id, &[(LOG_WRITES, 100.0)]).await;
    }
}

#[tokio::test]
async fn the_full_lock_read_waits_for_both_the_log_and_data_io() {
    ask(LOCK_DETAILS, vec![load(&[])]).await.0.unwrap();
    for metric in [LOG_WRITES, "avg_data_io_percent"] {
        stopped_by(LOCK_DETAILS, &[(metric, 100.0)], metric).await;
    }
}

/// No statement after the check may be sent when the limiting resource is busy.
async fn stopped_by(id: &str, high: &[(&str, f64)], named: &str) {
    let (ended, sent) = ask(id, vec![load(high)]).await;
    let error = ended.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Pressure, "{id}");
    let reading = error.diagnostic().unwrap().pressure.as_ref().unwrap();
    assert_eq!(reading.metric.as_deref(), Some(named), "{id}");
    assert_eq!(sent, [""; 0], "{id}");
}

#[tokio::test]
async fn neither_question_goes_out_while_the_cpu_is_at_its_limit() {
    for id in ABOUT_THE_LOG {
        for cpu in ["avg_cpu_percent", "avg_instance_cpu_percent"] {
            stopped_by(id, &[(LOG_WRITES, 100.0), (cpu, 70.0)], cpu).await;
        }
    }
}

#[tokio::test]
async fn neither_question_goes_out_while_the_data_reads_are_at_their_limit() {
    for id in ABOUT_THE_LOG {
        stopped_by(id, &[(LOG_WRITES, 100.0), ("avg_data_io_percent", 80.0)], "avg_data_io_percent").await;
    }
}

/// Whoever holds a lock can be why the workers are short, and the question takes only one. The other one's row doesn't
/// say how many it takes.
#[tokio::test]
async fn only_the_question_about_the_lock_goes_out_while_the_workers_are_at_their_limit_too() {
    const WORKERS: &str = "max_worker_percent";
    let high = [(LOG_WRITES, 100.0), (WORKERS, 50.0)];
    goes_out(PARTICIPANT_SQL, &high).await;
    stopped_by(WHICH_PART_OF_THE_LOG, &high, WORKERS).await;
}

#[tokio::test]
async fn neither_question_goes_out_while_nobody_knows_the_load() {
    let full = load(&[(LOG_WRITES, 100.0)]);
    let old = replace(&full, &[("sample_at", Val::Text("2020-01-01T06:00:00Z".into()))]);
    for id in ABOUT_THE_LOG {
        for load in [vec![], vec![old.clone()], vec![replace(&full, &[(LOG_WRITES, Val::Null)])]] {
            let (ended, sent) = ask(id, load).await;
            let stopped = CollectionStop::from_error(&ended.unwrap_err());
            assert_eq!(stopped, CollectionStop::PressureUnavailable, "{id}");
            assert_eq!(sent, [""; 0], "{id}");
        }
    }
}

/// It passes the same check as the one about the components of the log, and its row says nothing about itself.
#[tokio::test]
async fn a_question_that_says_nothing_about_the_log_waits_until_there_is_room() {
    const COMPILATION: &str = "mssql.query-compilation";
    ask(COMPILATION, vec![load(&[])]).await.0.unwrap();
    stopped_by(COMPILATION, &[(LOG_WRITES, 100.0)], LOG_WRITES).await;
}
