//! What every engine that can be asked says about a read whose connection was cut. Each provider runs this against its
//! own real server, with a login that has no extra rights.
use culprit_protocol::{
    SourceShutdown,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSessions, SessionJournal},
};
use culprit_read::QuestionSessions;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::Instant,
};

/// How long the lost statement runs on the server. The connection is cut and the first questions are answered before that.
pub(crate) const STATEMENT: Duration = Duration::from_secs(4);

/// The time limit of a read that never ends by itself, for the server to end.
pub(crate) const LIMIT: Duration = Duration::from_secs(4);

/// How long a statement does nothing before it sends. Its client is lost by then, so the buffers on the way are full at once,
/// and it waits there long before `LIMIT`. Its rows are large, because a server looks at `LIMIT` between two of them, and
/// buffers that still grow a little must not let it get there.
pub(crate) const SILENT: Duration = Duration::from_secs(2);

/// How long the server goes on sending to a client that doesn't take anything, where a test gives it such a limit. It isn't
/// the usual minute, so whoever reads it back has it from the server.
pub(crate) const SENDING: Duration = Duration::from_secs(5);

/// Which login sends the statement or the question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Login {
    Limited,
    Admin,
}

pub(crate) fn environment(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} comes from the owned provider fixture"))
}

impl Login {
    pub(crate) fn credentials(self) -> (String, String) {
        match self {
            Self::Limited => (environment("CULPRIT_SMOKE_LIMITED_USER"), environment("CULPRIT_SMOKE_LIMITED_PASSWORD")),
            Self::Admin => (environment("CULPRIT_SMOKE_USER"), environment("CULPRIT_SMOKE_PASSWORD")),
        }
    }
}

/// Forward each connection to the server until the gateway goes away. The server never hears that its clients have gone.
async fn gateway(server: u16) -> (u16, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (cut, gone) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut gone = gone.clone();
            tokio::spawn(async move {
                let mut server = TcpStream::connect(("127.0.0.1", server)).await.unwrap();
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => return,
                    _ = gone.wait_for(|gone| *gone) => {}
                }
                let _ = client.shutdown().await;
                std::future::pending::<()>().await;
            });
        }
    });
    (port, cut)
}

/// `read` runs a statement that takes `STATEMENT` through this port, and names its sessions in this journal.
async fn cut(
    server: u16,
    read: impl AsyncFnOnce(u16, Arc<dyn SessionJournal>) -> SourceShutdown,
) -> (RecordedSessions, Instant) {
    let (port, cut) = gateway(server).await;
    let journal = Arc::new(QuestionSessions::default());
    let started = Instant::now();
    let (shutdown, ()) = tokio::join!(read(port, journal.clone()), async {
        // The statement follows as soon as its session is written down.
        let named = async {
            while journal.sessions().known.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), named).await.expect("the read writes its session down");
        println!("its session was written down {:?} after the read began", started.elapsed());
        tokio::time::sleep(Duration::from_millis(500)).await;
        cut.send(true).unwrap();
    });
    assert_eq!(shutdown, SourceShutdown::Unconfirmed);
    let sessions = journal.sessions();
    assert!(!sessions.known.is_empty() && sessions.opening == 0 && !sessions.unnamed, "{sessions:?}");
    (sessions, started)
}

pub(crate) async fn a_cut_read_runs_until_its_server_says_that_it_ended(
    server: u16,
    read: impl AsyncFnOnce(u16, Arc<dyn SessionJournal>) -> SourceShutdown,
    ask: impl AsyncFn(&RecordedSessions) -> ReadCheck,
) {
    let (sessions, started) = cut(server, read).await;
    assert_eq!(ask(&sessions).await, ReadCheck { end: ReadEnd::Running, lost: Default::default() });
    // The login of a lost connection has no name, so it waits for whatever the server shows as Culprit's own.
    let opening = RecordedSessions { opening: 1, ..Default::default() };
    assert_eq!(ask(&opening).await.end, ReadEnd::Running, "the statement carries Culprit's tag");
    until_ended(async || ask(&sessions).await).await;
    assert!(started.elapsed() >= STATEMENT, "the statement was still running");
    assert_eq!(ask(&opening).await.end, ReadEnd::Ended, "nothing of Culprit runs any more");
}

/// Ask until the server says that the statement has ended.
async fn until_ended(ask: impl AsyncFn() -> ReadCheck) {
    let answered = async {
        loop {
            match ask().await.end {
                ReadEnd::Running => tokio::time::sleep(Duration::from_millis(500)).await,
                end => return end,
            }
        }
    };
    let end = tokio::time::timeout(STATEMENT * 3, answered).await.expect("the statement ends");
    assert_eq!(end, ReadEnd::Ended);
}

/// The server ends the statement at the limit that it confirmed, although it never hears that its client has gone. So
/// nothing of it is left when the hold of its group ends by time. Returns how much longer the server may go on sending.
pub(crate) async fn a_cut_read_ends_at_the_limit_that_its_server_confirmed(
    server: u16,
    read: impl AsyncFnOnce(u16, Arc<dyn SessionJournal>) -> SourceShutdown,
    ask: impl AsyncFn(&RecordedSessions) -> ReadCheck,
) -> Duration {
    let (sessions, started) = cut(server, read).await;
    let limit = sessions.known.iter().find_map(|session| session.limit()).expect("the server reads its limit back");
    assert_eq!(Duration::from_millis(limit.statement_ms), LIMIT);
    let sending = Duration::from_millis(limit.sending_ms);
    let longest = LIMIT + sending;
    assert_eq!(sessions.longest_statement(), Some(longest));
    assert_eq!(ask(&sessions).await.end, ReadEnd::Running);
    let mut longest_question = Duration::ZERO;
    loop {
        let asked = Instant::now();
        let end = ask(&sessions).await.end;
        longest_question = longest_question.max(asked.elapsed());
        if end == ReadEnd::Ended {
            break;
        }
        let elapsed = started.elapsed();
        assert!(elapsed < longest + Duration::from_secs(10), "{end:?} after {elapsed:?}, longer than its limit allows");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    println!("seen as ended {:?} after the read began, with a limit of {LIMIT:?}", started.elapsed());
    println!("the longest question about it took {longest_question:?}");
    assert!(started.elapsed() >= LIMIT, "something else ended it");
    sending
}

/// This one sends rows to a client that no longer reads. Its own limit doesn't end that, but the one for the sending does.
/// Returns that one.
pub(crate) async fn a_cut_read_that_sends_ends_at_the_limit_for_sending(
    server: u16,
    read: impl AsyncFnOnce(u16, Arc<dyn SessionJournal>) -> SourceShutdown,
    ask: impl AsyncFn(&RecordedSessions) -> ReadCheck,
) -> Duration {
    let started = Instant::now();
    let sending = a_cut_read_ends_at_the_limit_that_its_server_confirmed(server, read, ask).await;
    assert!(started.elapsed() >= SILENT + SENDING, "its own limit ended it");
    sending
}

/// Ask whoever owns the server's container to restart it. The answer is the port that Docker publishes it on from then on.
async fn restart() -> u16 {
    let owner = environment("CULPRIT_SMOKE_RESTART").parse::<u16>().unwrap();
    let mut owner = TcpStream::connect(("127.0.0.1", owner)).await.unwrap();
    let mut port = String::new();
    owner.read_to_string(&mut port).await.unwrap();
    port.parse().expect("the owner says what went wrong")
}

/// The answer is the port of the restarted server.
pub(crate) async fn a_restart_ends_a_read(
    server: u16,
    read: impl AsyncFnOnce(u16, Arc<dyn SessionJournal>) -> SourceShutdown,
    ask: impl AsyncFn(u16, &RecordedSessions) -> ReadCheck,
) -> u16 {
    let (sessions, _) = cut(server, read).await;
    assert_eq!(ask(server, &sessions).await.end, ReadEnd::Running);
    let server = restart().await;
    let answered = async {
        loop {
            match ask(server, &sessions).await.end {
                ReadEnd::Unknown(EndUnknown::NoAnswer) => tokio::time::sleep(Duration::from_secs(1)).await,
                end => return end,
            }
        }
    };
    let end = tokio::time::timeout(Duration::from_secs(180), answered).await.expect("the server starts again");
    assert_eq!(end, ReadEnd::Ended);
    server
}

/// The next test uses the same server and may count what runs there, so this one waits until its statement has ended.
pub(crate) async fn a_login_that_cant_see_the_read_doesnt_end_it(
    server: u16,
    read: impl AsyncFnOnce(u16, Arc<dyn SessionJournal>) -> SourceShutdown,
    ask: impl AsyncFn(Login, &RecordedSessions) -> ReadCheck,
) {
    let (sessions, _) = cut(server, read).await;
    assert_eq!(ask(Login::Limited, &sessions).await, ReadCheck::unknown(EndUnknown::Hidden));
    until_ended(async || ask(Login::Admin, &sessions).await).await;
}
