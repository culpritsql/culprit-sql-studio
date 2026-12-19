//! Own accepted requests through completion, including cancellation and worker failure.
mod http;

use culprit_archive_web::{ArchiveWebApp, MAX_CONCURRENT_REQUESTS};
use culprit_model::{Error, ErrorCode, Result, t};
use std::{io, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

const DRAIN_TIMEOUT: Duration = culprit_model::limits::QUERY_TIMEOUT;
const ABORT_GRACE: Duration = Duration::from_secs(1);
type Requests = JoinSet<io::Result<()>>;

pub(super) async fn serve(listener: TcpListener, app: Arc<ArchiveWebApp>) -> Result<()> {
    let shutdown = CancellationToken::new();
    let mut requests = Requests::new();
    let stopped = accept(listener, app, &mut requests, &shutdown).await;
    let settled = drain(&mut requests, &shutdown, DRAIN_TIMEOUT).await;
    match (stopped, settled) {
        (Err(primary), Err(cleanup)) => Err(primary.with_hint(cleanup.message)),
        (Ok(()), result) | (result, Ok(())) => result,
    }
}

async fn accept(
    listener: TcpListener,
    app: Arc<ArchiveWebApp>,
    requests: &mut Requests,
    shutdown: &CancellationToken,
) -> Result<()> {
    let signal = tokio::signal::ctrl_c();
    tokio::pin!(signal);
    let capacity = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    loop {
        tokio::select! {
            biased;
            result = &mut signal => return result.map_err(|error| Error::internal(error.to_string())),
            Some(completed) = requests.join_next(), if !requests.is_empty() => {
                // A disconnected or slow client only ends its own request. A failing task stops the server.
                if completed.is_err() {
                    return Err(task_failed());
                }
            }
            // Reserve one additional task for the short 503 write. Pause acceptance while it is occupied.
            accepted = listener.accept(), if requests.len() <= MAX_CONCURRENT_REQUESTS => {
                let (stream, _) = accepted.map_err(|error| Error::internal(error.to_string()))?;
                let child = shutdown.child_token();
                if let Ok(permit) = capacity.clone().try_acquire_owned() {
                    let app = app.clone();
                    requests.spawn(async move {
                        let _permit = permit;
                        http::handle_connection(stream, app, child).await
                    });
                } else {
                    requests.spawn(http::reject_busy(stream, child));
                }
            }
        }
    }
}

fn task_failed() -> Error {
    Error::internal(t!("archive_web.cli.task_failed"))
}

async fn drain(requests: &mut Requests, shutdown: &CancellationToken, budget: Duration) -> Result<()> {
    shutdown.cancel();
    let pending = async {
        let mut failed = false;
        while let Some(completed) = requests.join_next().await {
            failed |= completed.is_err();
        }
        if failed { Err(task_failed()) } else { Ok(()) }
    };
    match timeout(budget, pending).await {
        Ok(result) => result,
        Err(_) => {
            // Tokio cannot interrupt synchronous work. Bound the join even after requesting abort.
            let _ = timeout(ABORT_GRACE, requests.shutdown()).await;
            Err(Error::new(ErrorCode::Timeout, t!("archive_web.cli.shutdown_incomplete")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_reports_an_uncooperative_task_and_reaps_the_aborted_handle() {
        let shutdown = CancellationToken::new();
        let mut requests = Requests::new();
        requests.spawn(std::future::pending());
        let error = drain(&mut requests, &shutdown, Duration::from_millis(10)).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout);
        assert!(shutdown.is_cancelled());
        assert!(requests.is_empty());
    }

    #[tokio::test]
    async fn shutdown_reports_task_failure_after_other_requests_settle() {
        let shutdown = CancellationToken::new();
        let mut requests = Requests::new();
        let failed = requests.spawn(std::future::pending());
        failed.abort();
        let child = shutdown.child_token();
        requests.spawn(async move {
            child.cancelled().await;
            Err(io::ErrorKind::BrokenPipe.into())
        });
        let error = drain(&mut requests, &shutdown, Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(error.message, t!("archive_web.cli.task_failed"));
        assert!(requests.is_empty());
    }
}
