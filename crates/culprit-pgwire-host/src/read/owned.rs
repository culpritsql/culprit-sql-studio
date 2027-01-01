use super::response::{ReadOutput, ReadRow, ReadRows};
use super::*;
use culprit_pgwire::{READY_AFTER_ERROR, Response, send_read};
use culprit_read::{ReadProgress, ReadTaskOutcome};
use futures_util::{StreamExt, future::BoxFuture};
use tokio::sync::{mpsc, oneshot};
use tokio_postgres::SimpleQueryMessage;

pub(super) enum ReadDispatch {
    Simple,
    Array(ArrayParameter),
}
pub(super) struct ReadRequest {
    /// What the policy puts in front of a read. The setup of the session goes without it.
    pub before: Option<&'static str>,
    pub sql: String,
    pub row_limit: usize,
    pub byte_limit: usize,
    pub timeout: Duration,
    /// When the server ends the statement itself.
    pub server_limit: Duration,
    /// The end of the whole read.
    pub deadline: Instant,
    pub dispatch: ReadDispatch,
    pub profile: Option<culprit_read::NativeProfileGuard>,
}
pub(super) struct ReadTask {
    pub client: Client,
    pub driver: Option<tokio::task::AbortHandle>,
    pub connector: Connector,
    pub request: ReadRequest,
    pub metrics: ReadMetricsRecorder,
    pub template: Option<String>,
    pub fence: culprit_read::ReadFence,
    pub connection_phase: Option<culprit_read::ReadConnectionPhaseGuard>,
}
#[derive(Default)]
struct QueryProgress {
    counters: ReadProgress,
    started: AtomicBool,
}
struct TaskResult {
    result: NativeResult<ReadRows>,
    confirmed: bool,
    interrupted: bool,
    outcome: ReadTaskOutcome,
}
/// What a statement came to.
struct Answer<'a> {
    result: NativeResult<ReadRows>,
    session: Session<'a>,
}
/// What the session does after its statement. The two ends differ: a server sends an error at once and is ready for the next
/// statement later.
enum Session<'a> {
    Ready,
    /// The server has ended the statement with an error. This ends when it's ready for the next one, or with `false` if the
    /// connection is lost before that.
    GetsReady(BoxFuture<'a, bool>),
    /// Nobody knows whether the statement still runs.
    Lost,
}
/// What became of a session after its statement.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Ready,
    /// The statement has ended, and nobody waits any longer for the session.
    NotReady,
    Lost,
}
impl ReadTask {
    // Kept outside the source future: cleanup continues when the controller retires that future.
    pub(super) async fn run(mut self, output: ReadOutput, cancellation: oneshot::Receiver<()>) -> CompletedRead {
        let lifetime = match self.fence.start_work() {
            Ok(lifetime) => lifetime,
            Err(error) => return CompletedRead { client: None, result: Err(error.into()), confirmed: false },
        };
        let progress = QueryProgress::default();
        let started = std::time::Instant::now();
        let settled = self.settle(output, &progress, cancellation).await;
        self.metrics.finish(self.template.as_deref(), started.elapsed(), &progress.counters, &settled.outcome);
        if let Some(phase) = self.connection_phase.take() {
            let outcome = if !settled.confirmed {
                culprit_protocol::ReadConnectionOutcome::Unconfirmed
            } else {
                match &settled.result {
                    Ok(_) => culprit_protocol::ReadConnectionOutcome::Completed,
                    Err(error) => culprit_protocol::ReadConnectionOutcome::from_error(&error.error),
                }
            };
            phase.finish(outcome);
        }
        lifetime.complete(if settled.confirmed { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed });
        // A delayed CancelRequest must never race a later statement on a reused session.
        let client = (!settled.interrupted && settled.confirmed).then_some(self.client);
        CompletedRead { client, result: settled.result, confirmed: settled.confirmed }
    }
    async fn settle(
        &self,
        output: ReadOutput,
        progress: &QueryProgress,
        mut cancellation: oneshot::Receiver<()>,
    ) -> TaskResult {
        if let Some(profile) = &self.request.profile
            && let Err(error) = profile.ensure_active()
        {
            // No driver call has started. Keep the original client for its existing close owner.
            return TaskResult {
                result: Err(error.into()),
                confirmed: true,
                interrupted: false,
                outcome: ReadTaskOutcome::stopped(CollectionStop::SourceChanged),
            };
        }
        let retention = output.retention_control();
        let (limits, mut limit_reached) = mpsc::channel(1);
        let started = std::time::Instant::now();
        let query = drain(&self.client, self.connector.policy(), &self.request, progress, limits, output);
        tokio::pin!(query);
        let reason = tokio::select! {
            biased;
            _ = &mut cancellation => CollectionStop::Cancelled,
            _ = tokio::time::sleep(self.request.timeout) => CollectionStop::TimedOut,
            Some(reason) = limit_reached.recv() => reason,
            Answer { result, session } = &mut query => {
                let at_its_limit = started.elapsed() >= self.request.server_limit;
                let next = match session {
                    Session::Ready => Next::Ready,
                    Session::GetsReady(ready) => self.gets_ready(ready, cancellation).await,
                    Session::Lost => Next::Lost,
                };
                let confirmed = next != Next::Lost;
                let timed_out = result.as_ref().err().is_some_and(|error| error.error.code == culprit_model::ErrorCode::Timeout);
                // A limit can be signalled during this same final poll, before a later protocol error returns.
                let mut outcome = limit_reached.try_recv().ok().map(ReadTaskOutcome::stopped).unwrap_or_default();
                outcome.failed = result.is_err();
                outcome.timed_out |= timed_out;
                outcome.unconfirmed = !confirmed;
                let cancelled =
                    result.as_ref().err().is_some_and(|failure| crate::connect::is_cancelled_there(&failure.error));
                let result = result.map_err(|mut failure| {
                    if cancelled {
                        failure.error = crate::connect::told_by_its_time(failure.error, at_its_limit);
                    }
                    if next == Next::NotReady {
                        failure.error = culprit_model::locate_error!(failure.error, "pgwire.session.not_ready");
                    }
                    failure
                });
                // Somebody else asked the server to stop it, and another request could still arrive and hit the next
                // statement.
                let interrupted = next == Next::NotReady || (cancelled && !at_its_limit);
                return TaskResult { result, confirmed, interrupted, outcome };
            }
        };
        retention.discard();
        let mut error = reason.error();
        let confirmed = if !progress.started.load(Ordering::Acquire) {
            true
        } else {
            match self.connector.stop(&self.client).until_answered(&mut query).await {
                // This session has no other statement, so nobody waits until it's ready for one.
                Ok(answer) => !matches!(answer.session, Session::Lost),
                Err(unanswered) => {
                    if !unanswered.delivered {
                        error = culprit_model::locate_error!(error, "pgwire.stop.not_delivered");
                    }
                    false
                }
            }
        };
        let outcome = ReadTaskOutcome { unconfirmed: !confirmed, ..ReadTaskOutcome::stopped(reason) };
        TaskResult {
            // The session turns it into an unconfirmed stop when nobody confirmed it.
            result: Err(error.into()),
            confirmed,
            interrupted: true,
            outcome,
        }
    }
    /// Nothing runs any more, so no request to stop goes out. A session that isn't ready in this time is closed.
    async fn gets_ready(&self, ready: BoxFuture<'_, bool>, cancellation: oneshot::Receiver<()>) -> Next {
        let end = self.request.deadline.min(Instant::now() + READY_AFTER_ERROR);
        let ready = tokio::select! {
            biased;
            _ = cancellation => None,
            ready = tokio::time::timeout_at(end, ready) => ready.ok(),
        };
        match ready {
            Some(true) => Next::Ready,
            Some(false) => Next::Lost,
            None => {
                self.driver.iter().for_each(tokio::task::AbortHandle::abort);
                Next::NotReady
            }
        }
    }
}

enum Message {
    Description,
    Row(ReadRow),
    Other,
}
async fn drain<'a>(
    client: &'a Client,
    policy: &crate::WirePolicy,
    request: &ReadRequest,
    progress: &QueryProgress,
    limits: mpsc::Sender<CollectionStop>,
    output: ReadOutput,
) -> Answer<'a> {
    progress.started.store(true, Ordering::Release);
    let parameter = match &request.dispatch {
        ReadDispatch::Simple => None,
        ReadDispatch::Array(values) => Some(super::array_value(values)),
    };
    match send_read(client, request.before, &request.sql, policy.statement_suffix, parameter).await {
        Ok(Response::Text(stream)) => {
            let stream = stream.map(|message| {
                message.map(|message| match message {
                    SimpleQueryMessage::RowDescription(_) => Message::Description,
                    SimpleQueryMessage::Row(row) => Message::Row(ReadRow::Text(row)),
                    _ => Message::Other,
                })
            });
            drain_messages(stream, request, progress, limits, output).await
        }
        Ok(Response::Typed(stream)) => {
            let stream = stream.map(|row| row.map(|row| Message::Row(ReadRow::Native(row))));
            drain_messages(stream, request, progress, limits, output).await
        }
        Err(error) => {
            // It failed before it began to run, and the driver kept nothing of its answer. An empty message has its
            // answer only after everything that the server still owed.
            let session = match error.as_db_error() {
                Some(_) => Session::GetsReady(Box::pin(async { client.check_connection().await.is_ok() })),
                None => Session::Lost,
            };
            Answer { result: Err(error.into()), session }
        }
    }
}
async fn drain_messages<'a>(
    stream: impl futures_util::Stream<Item = std::result::Result<Message, tokio_postgres::Error>> + Send + 'a,
    request: &ReadRequest,
    progress: &QueryProgress,
    limits: mpsc::Sender<CollectionStop>,
    mut output: ReadOutput,
) -> Answer<'a> {
    let mut stream = Box::pin(stream);
    let mut budget = culprit_protocol::ReadBudget::new(request.row_limit, request.byte_limit);
    let mut failure: Option<NativeReadFailure> = None;
    let mut sets = 0;
    while let Some(message) = stream.next().await {
        match message {
            Ok(Message::Description) => {
                sets += 1;
                if sets > 1 && failure.is_none() {
                    failure = Some(CollectionStop::InvalidPage.error().into());
                    let _ = limits.try_send(CollectionStop::InvalidPage);
                }
            }
            Ok(Message::Row(row)) => {
                if failure.is_some() || output.discarding() {
                    continue;
                }
                let bytes = match row.value_bytes() {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        let _ = limits.try_send(CollectionStop::from_error(&error));
                        output.discard();
                        failure = Some(error.into());
                        continue;
                    }
                };
                progress.counters.row_arrived();
                progress.counters.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
                let retained = match budget.row_started().and_then(|_| budget.charge_values(bytes)) {
                    Ok(()) => output.push(row, bytes).await,
                    Err(error) => Err(error),
                };
                if let Err(error) = retained {
                    let _ = limits.try_send(CollectionStop::from_error(&error));
                    output.discard();
                    failure = Some(error.into());
                }
            }
            Ok(Message::Other) => (),
            Err(error) => {
                // The error of the server ends the statement on its own. A transport error proves nothing.
                let is_from_the_server = error.as_db_error().is_some();
                let mut error = NativeReadFailure::from(error);
                error.rows_arrived = progress.counters.rows.load(Ordering::Relaxed) > 0;
                if !is_from_the_server {
                    return Answer { result: Err(error), session: Session::Lost };
                }
                progress.counters.drained.store(true, Ordering::Release);
                let ready = async move {
                    while let Some(message) = stream.next().await {
                        if message.is_err() {
                            return false;
                        }
                    }
                    true
                };
                return Answer { result: Err(failure.unwrap_or(error)), session: Session::GetsReady(Box::pin(ready)) };
            }
        }
    }
    progress.counters.drained.store(true, Ordering::Release);
    let result = match failure {
        Some(error) => Err(error),
        None => Ok(output.finish().await),
    };
    Answer { result, session: Session::Ready }
}
