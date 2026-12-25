//! What every engine that can be asked says about a read whose connection was cut. Each provider runs this against its
//! own real server, with a login that has no extra rights.
use culprit_process::fixture::Fixture;
use culprit_protocol::{
    SourceShutdown,
    lost_read::{EndUnknown, ReadCheck, ReadEnd, RecordedSessions, SessionJournal},
};
use culprit_read::QuestionSessions;
use std::{sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::watch, time::Instant};

/// How long the lost statement runs on the server.
pub(crate) const STATEMENT: Duration = Duration::from_secs(8);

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
                let mut server = tokio::net::TcpStream::connect(("127.0.0.1", server)).await.unwrap();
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
        tokio::time::sleep(Duration::from_secs(2)).await;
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

/// Restart the container of the owned server. Docker gives it another port, and this returns it.
fn restart() -> u16 {
    let docker = |arguments: [&str; 2]| {
        // The fixture may run on another daemon, which these name.
        let daemon = ["DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"];
        let docker = daemon.into_iter().fold(Fixture::program("docker"), |docker, key| match std::env::var_os(key) {
            Some(value) => docker.env(key, value),
            None => docker,
        });
        let run = docker.args(arguments).output().unwrap();
        assert!(run.status.success(), "{arguments:?}: {}", String::from_utf8_lossy(&run.stderr));
        String::from_utf8(run.stdout).unwrap()
    };
    let container = environment("CULPRIT_SMOKE_CONTAINER");
    docker(["restart", &container]);
    let published = docker(["port", &container]);
    published.lines().next().and_then(|line| line.rsplit(':').next()?.trim().parse().ok()).expect("a published port")
}

pub(crate) async fn a_restart_ends_a_read(
    server: u16,
    read: impl AsyncFnOnce(u16, Arc<dyn SessionJournal>) -> SourceShutdown,
    ask: impl AsyncFn(u16, &RecordedSessions) -> ReadCheck,
) {
    let (sessions, _) = cut(server, read).await;
    assert_eq!(ask(server, &sessions).await.end, ReadEnd::Running);
    let server = restart();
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
