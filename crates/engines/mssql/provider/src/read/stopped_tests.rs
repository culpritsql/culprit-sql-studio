//! What a stopped statement leaves on the wire, and which part of it proves that the statement ended.
use super::*;
use crate::{
    interactive_tests::{column, message, part, row},
    scripted_tds::{DONE, STOPPED, login, reply},
};
use culprit_protocol::SourceShutdown;
use tokio::{io::AsyncWriteExt, net::TcpStream};

const ATTENTION: u8 = 0x06;

/// One thing the server does after the client has asked it to stop.
enum Then {
    /// A packet that isn't the last one of its message.
    Part(Vec<u8>),
    /// The last packet of a message.
    End(Vec<u8>),
    /// Bytes that aren't a packet.
    Raw(Vec<u8>),
    Close,
    Reset,
}
use Then::{Close, End, Part, Raw, Reset};

/// SQL Server sends the first rows in a packet that ends in the middle of one, and then the statement waits. The read
/// gives up and stops it. How did the read end, and what does the next one find?
async fn stopped(first: Vec<u8>, then: Vec<Then>) -> (CollectionStop, SourceShutdown) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = tiberius::Config::new();
    config.host("127.0.0.1");
    config.port(listener.local_addr().unwrap().port());
    config.authentication(tiberius::AuthMethod::sql_server("fixture", "fixture"));
    config.encryption(tiberius::EncryptionLevel::NotSupported);
    tokio::spawn(async move {
        let mut client = ready(&listener).await;
        message(&mut client).await.expect("the statement");
        part(&mut client, &first).await;
        assert_eq!(message(&mut client).await.expect("the stop").0, ATTENTION);
        for step in then {
            match step {
                Part(body) => part(&mut client, &body).await,
                End(body) => reply(&mut client, &body).await,
                Raw(bytes) => client.write_all(&bytes).await.unwrap(),
                Close => return,
                Reset => return client.set_zero_linger().unwrap(),
            }
        }
        // Nobody may send another statement here.
        assert!(message(&mut client).await.is_none(), "a stopped connection was used again");
        let mut next = ready(&listener).await;
        message(&mut next).await.expect("the next statement");
        reply(&mut next, &[column("id"), row("7"), DONE.to_vec()].concat()).await;
        message(&mut next).await;
    });
    let pool = Arc::new(Pool::new(config, None));
    let budget = CollectionBudget { statement_timeout_ms: 100, ..Default::default() };
    let mut reader = ReadSession::new(pool.clone(), budget);
    let error = reader.query("SELECT id FROM scripted_source", vec![], 100).await.unwrap_err().into_error();
    assert_eq!(SqlServerSession::connection_generation(&reader), None, "the connection was kept");
    let shutdown = reader.close().await;
    if shutdown == SourceShutdown::Quiescent {
        let mut next = ReadSession::new(pool, CollectionBudget::default());
        assert_eq!(next.query("SELECT id FROM scripted_source", vec![], 1).await.unwrap().len(), 1);
    }
    (CollectionStop::from_error(&error), shutdown)
}

async fn ready(listener: &tokio::net::TcpListener) -> TcpStream {
    let mut client = login(listener).await;
    reply(&mut client, &DONE).await;
    message(&mut client).await.expect("the session's own limits");
    reply(&mut client, &DONE).await;
    client
}

const CONFIRMED: (CollectionStop, SourceShutdown) = (CollectionStop::TimedOut, SourceShutdown::Quiescent);
const UNKNOWN: (CollectionStop, SourceShutdown) =
    (CollectionStop::CancellationUnconfirmed, SourceShutdown::Unconfirmed);

fn long_row() -> Vec<u8> {
    row("a value that is longer than the confirmation")
}

/// The first packet, which ends after `cut` bytes of a row, and the bytes that are still missing.
fn cut_row(cut: usize) -> (Vec<u8>, Vec<u8>) {
    let row = long_row();
    ([column("id"), long_row(), row[..cut].to_vec()].concat(), row[cut..].to_vec())
}

/// SQL Server ends the stopped answer first, and confirms the stop in a message of its own.
#[tokio::test]
async fn a_stop_is_confirmed_wherever_the_last_row_was_cut() {
    let cases = (1..long_row().len()).map(|cut| async move {
        let (first, rest) = cut_row(cut);
        let ended = stopped(first, vec![End([rest, DONE.to_vec()].concat()), End(STOPPED.to_vec())]).await;
        (cut, ended)
    });
    let ended = futures_util::future::join_all(cases).await;
    let lost: Vec<_> = ended.iter().filter(|(_, ended)| *ended != CONFIRMED).collect();
    assert!(lost.is_empty(), "{} of {} confirmations were lost: {lost:?}", lost.len(), ended.len());
}

#[tokio::test]
async fn a_confirmation_counts_wherever_its_packets_are_cut() {
    let cases = (1..STOPPED.len()).flat_map(|cut| [false, true].map(|own_message| (cut, own_message)));
    let cases = cases.map(|(cut, own_message)| async move {
        let (first, rest) = cut_row(9);
        let (start, end) = (STOPPED[..cut].to_vec(), STOPPED[cut..].to_vec());
        let then = if own_message {
            vec![End([rest, DONE.to_vec()].concat()), Part(start), End(end)]
        } else {
            vec![Part([rest, start].concat()), End(end)]
        };
        (cut, own_message, stopped(first, then).await)
    });
    for (cut, own_message, ended) in futures_util::future::join_all(cases).await {
        assert_eq!(ended, CONFIRMED, "cut after {cut} bytes, message of its own: {own_message}");
    }
}

/// Rows can hold the same bytes as the confirmation, also as the last ones of a packet.
#[tokio::test]
async fn only_the_end_of_a_message_can_confirm_a_stop() {
    let (first, rest) = cut_row(9);
    let rows = || [rest.clone(), STOPPED.to_vec(), long_row(), STOPPED.to_vec()].concat();
    let ended = || End([STOPPED.to_vec(), DONE.to_vec()].concat());
    assert_eq!(stopped(first.clone(), vec![Part(rows()), ended(), Close]).await, UNKNOWN);
    assert_eq!(stopped(first.clone(), vec![Part(rows()), ended(), End(STOPPED.to_vec())]).await, CONFIRMED);
    // The end of one message and the start of the next don't belong together.
    let halves = vec![End(STOPPED[..8].to_vec()), End(STOPPED[8..].to_vec()), Close];
    assert_eq!(stopped(first, halves).await, UNKNOWN);
}

#[tokio::test]
async fn a_stop_that_nobody_confirms_stays_unknown() {
    let (first, rest) = cut_row(9);
    let ended = [rest.clone(), DONE.to_vec()].concat();
    let unreadable = [&[0x7f, 1, 0, 21, 0, 0, 1, 0], &STOPPED[..]].concat();
    let cases = [
        ("closed at once", vec![Close]),
        ("closed in the row", vec![Part(rest), Close]),
        ("closed after the answer", vec![End(ended.clone()), Close]),
        ("closed in the confirmation", vec![End(ended.clone()), Part(STOPPED[..12].to_vec()), Close]),
        ("reset", vec![End(ended.clone()), Reset]),
        ("unreadable packet", vec![End(ended.clone()), Raw(unreadable)]),
        ("silent", vec![End(ended)]),
    ];
    let cases = cases.map(|(name, then)| {
        let first = first.clone();
        async move { (name, stopped(first, then).await) }
    });
    for (name, ended) in futures_util::future::join_all(cases).await {
        assert_eq!(ended, UNKNOWN, "{name}");
    }
}
