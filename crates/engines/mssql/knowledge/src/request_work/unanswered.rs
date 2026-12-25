//! What the activity poll saw of a request, for an incident that no follow-up has explained. It names who waited, for
//! how long and for what, and the session that SQL Server named as the blocker. It never guesses a cause.
use super::page_waits::report::incident::{unexplained, wait_end};
use crate::diagnostic_signal::MssqlDiagnosticSignal;
use culprit_model::{
    Result,
    i18n::{Message, MessageValue},
    key, message,
    plan::ActivityClient,
};
use culprit_protocol::{
    ActivityCondition, ActivityWaitOwner, DiagnosticLifecycle, TransactionWaitOwner,
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint},
    blocking::Blocking,
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::explanation::IncidentExplanation,
};

/// Why the incident of a request was opened.
#[derive(Clone, Copy)]
pub enum Trouble<'a> {
    Wait(&'a MssqlDiagnosticSignal),
    Condition(Option<ActivityCondition>),
}

/// `lifecycle` and `issue` say whether the cause can still become known. `chains` are those of this poll.
pub fn explain<Q, N: NativeSessionDetails, L: ActivityLock, Source, Lock>(
    trouble: Trouble<'_>,
    lifecycle: DiagnosticLifecycle,
    issue: Option<&DiagnosticAnalysisIssue>,
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    chains: Option<&Blocking<Lock>>,
    request: &RequestPoint<N, L>,
) -> Result<IncidentExplanation<Q>> {
    let sought = match trouble {
        Trouble::Wait(MssqlDiagnosticSignal::RequestMemory { .. }) => Sought::Memory,
        Trouble::Wait(MssqlDiagnosticSignal::CompilationAdmission { .. }) => Sought::Compilation,
        Trouble::Wait(MssqlDiagnosticSignal::WorkerStarvation { .. }) => Sought::Worker,
        Trouble::Wait(MssqlDiagnosticSignal::LogRateGovernance { .. }) => Sought::LogRate,
        Trouble::Wait(page) => return unexplained(frame, request, page, lifecycle, issue),
        Trouble::Condition(Some(ActivityCondition::Blocked)) if request.waiting_on_lock == Some(true) => Sought::Lock,
        Trouble::Condition(Some(ActivityCondition::Blocked)) => Sought::Turn,
        Trouble::Condition(Some(ActivityCondition::LongRunning)) => Sought::End,
        Trouble::Condition(Some(ActivityCondition::IdleBlocker)) => return Ok(idle_blocker(frame, chains, request)),
        Trouble::Condition(None) => return Ok(IncidentExplanation::default()),
    };
    Ok(sought.words(wait_end(issue, lifecycle), frame, request))
}

/// The session needed nothing. Others waited for it, because it left a transaction open and ran nothing.
fn idle_blocker<Q, N: NativeSessionDetails, L: ActivityLock, Source, Lock>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    chains: Option<&Blocking<Lock>>,
    blocker: &RequestPoint<N, L>,
) -> IncidentExplanation<Q> {
    let session = blocker.key.session.id.as_str();
    let idle_ms = blocker.session_context.as_ref().and_then(|context| context.last_request_end_age_ms);
    let (idle, idle_time) = measured(idle_ms);
    let (begun, age) = measured(blocker.transaction_age_ms);
    let seen = message!(
        "view.unanswered.idle_blocker",
        session = session,
        idle = idle,
        idle_time = idle_time,
        begun = begun,
        age = age
    );
    let details = std::iter::once(seen)
        .chain(client(session, blocker.client.as_ref()))
        .chain([message!("view.unanswered.idle_blocker_cause")]);
    IncidentExplanation {
        victim_summary: chains.and_then(|chains| waiting_for(frame, chains, blocker)),
        mechanism: Some(Message::paragraph(details.collect())),
        action: Some(message!("view.unanswered.action.idle_blocker", session = session)),
        ..IncidentExplanation::default()
    }
}

/// How many sessions waited for this one, directly or through others, and which of them waited longest.
fn waiting_for<N: NativeSessionDetails, L: ActivityLock, Source, Lock>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    chains: &Blocking<Lock>,
    blocker: &RequestPoint<N, L>,
) -> Option<Message> {
    let session = &blocker.key.session;
    let named = |owner: &ActivityWaitOwner| owner.session().as_ref() == Some(session);
    let chain = chains.chains.iter().find(|chain| chain.tree.owner.as_ref().is_some_and(named))?;
    let whole = frame.read_complete() && frame.native().coverage.fully_observed();
    let mut words = vec![message!(
        "view.unanswered.idle_waiters",
        session = session.id.as_str(),
        n = chain.waiters,
        count = MessageValue::Digits(chain.waiters.to_string()),
        whole = MessageValue::keyword(if whole { "yes" } else { "no" })
    )];
    let longest = chain
        .tree
        .descendants()
        .into_iter()
        .filter_map(|waiter| waiter.owner.as_ref()?.session())
        .flat_map(|waiter| frame.index().by_session().get(&waiter).into_iter().flatten().copied())
        .filter(|row| blockers(row).next().is_some())
        .filter_map(|row| Some((row.request_wait()?.elapsed_ms?.get(), row)))
        .max_by_key(|(elapsed, _)| *elapsed);
    if let Some((elapsed, row)) = longest {
        let waiter = row.key.session.id.as_str();
        let time = MessageValue::Duration(elapsed as f64);
        words.push(message!("view.unanswered.idle_longest", session = waiter, time = time));
        words.extend(client(waiter, row.client.as_ref()));
    }
    Some(Message::paragraph(words))
}

/// What the request needed to go on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sought {
    Lock,
    /// Another session blocked it, and not with a lock.
    Turn,
    Memory,
    Compilation,
    Worker,
    LogRate,
    /// It ran for long, and nothing says that it waited for one thing.
    End,
}

impl Sought {
    fn words<Q, N: NativeSessionDetails, L: ActivityLock, Source>(
        self,
        end: MessageValue,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        request: &RequestPoint<N, L>,
    ) -> IncidentExplanation<Q> {
        let who = client(&request.key.session.id, request.client.as_ref());
        let affected: Vec<_> = self.waited(request).into_iter().chain(who).collect();
        let victim_summary = (!affected.is_empty()).then(|| Message::paragraph(affected));
        let blocker = Blocker::of(frame, request);
        let mut details = Vec::new();
        if self == Self::End {
            details.extend(current_wait(request));
        }
        match &blocker {
            Some(blocker) => details.extend(blocker.words()),
            None if self == Self::Lock => details.push(message!("view.unanswered.no_blocker")),
            None => {}
        }
        details.push(match self {
            Self::End => message!("view.unanswered.long_request_cause", end = end),
            Self::Lock => message!("view.unanswered.lock_cause", end = end),
            _ => message!("view.page_waits.unexplained.cause", end = end),
        });
        IncidentExplanation {
            victim_summary,
            mechanism: Some(Message::paragraph(details)),
            action: Some(self.next_step(blocker.as_ref())),
            ..IncidentExplanation::default()
        }
    }

    fn waited<N, L>(self, request: &RequestPoint<N, L>) -> Option<Message> {
        let session = request.key.session.id.as_str();
        let key = match self {
            Self::End => {
                let (timed, time) = measured(request.elapsed_ms);
                return Some(message!("view.unanswered.long_request", session = session, timed = timed, time = time));
            }
            Self::Lock => key!("view.unanswered.lock"),
            Self::Turn => key!("view.unanswered.blocked"),
            Self::Memory => key!("view.unanswered.memory"),
            Self::Compilation => key!("view.unanswered.compilation"),
            Self::Worker => key!("view.unanswered.worker"),
            Self::LogRate => key!("view.unanswered.log_rate"),
        };
        let wait = request.wait.as_ref()?;
        let native = wait.native_type.as_deref()?;
        let (timed, time) = measured(wait.elapsed_ms);
        Some(Message::catalog(
            key,
            &[("session", session.into()), ("timed", timed), ("time", time), ("wait", native.into())],
        ))
    }

    fn next_step<N, L>(self, blocker: Option<&Blocker<'_, RequestPoint<N, L>>>) -> Message {
        if let Some(Blocker::Session { id, seen }) = blocker {
            let id = *id;
            return if seen.is_some_and(left_open) {
                message!("view.unanswered.action.idle_blocker", session = id)
            } else {
                message!("view.unanswered.action.blocker", session = id)
            };
        }
        match self {
            Self::Lock => message!("view.unanswered.action.lock"),
            Self::Memory => message!("view.unanswered.action.memory"),
            Self::Compilation => message!("view.unanswered.action.compilation"),
            Self::Worker => message!("view.unanswered.action.worker"),
            Self::LogRate => message!("view.unanswered.action.log_rate"),
            Self::Turn | Self::End => message!("view.unanswered.action.long_request"),
        }
    }
}

/// What SQL Server named as the blocker, with the row of the same poll that shows this session.
enum Blocker<'a, Row> {
    Session { id: &'a str, seen: Option<&'a Row> },
    Transaction(TransactionWaitOwner),
}

impl<'a, N: NativeSessionDetails, L: ActivityLock> Blocker<'a, RequestPoint<N, L>> {
    fn of<Source>(
        frame: &ActivityFrameEvidence<'a, RequestPoint<N, L>, Source>,
        request: &'a RequestPoint<N, L>,
    ) -> Option<Self> {
        blockers(request).find_map(|owner| match owner {
            ActivityWaitOwner::Session { id, .. } => {
                let session = owner.session().filter(|session| !frame.session_generation_is_disqualified(session));
                let rows = session.and_then(|session| frame.index().by_session().get(&session));
                let seen = rows.and_then(|rows| rows.iter().find(|row| row.key.request.is_some()).or(rows.first()));
                Some(Self::Session { id, seen: seen.copied() })
            }
            ActivityWaitOwner::Transaction { owner, .. } => Some(Self::Transaction(*owner)),
            ActivityWaitOwner::Unknown { .. } => None,
        })
    }

    fn words(&self) -> Vec<Message> {
        match self {
            Self::Session { id, seen: None } => vec![message!("view.unanswered.blocker", session = *id)],
            Self::Session { id, seen: Some(row) } => {
                let state = match (left_open(row), row.key.request.is_some()) {
                    (true, _) => "open",
                    (_, true) => "running",
                    _ => "idle",
                };
                let state =
                    message!("view.unanswered.blocker_state", session = *id, state = MessageValue::keyword(state));
                [message!("view.unanswered.blocker", session = *id), state]
                    .into_iter()
                    .chain(client(id, row.client.as_ref()))
                    .collect()
            }
            Self::Transaction(owner) => {
                let owner = MessageValue::keyword(match owner {
                    TransactionWaitOwner::Orphaned => "orphaned",
                    TransactionWaitOwner::Recovery => "recovery",
                    TransactionWaitOwner::Active | TransactionWaitOwner::Prepared => "other",
                });
                vec![message!("view.unanswered.blocker_transaction", owner = owner)]
            }
        }
    }
}

/// The sessions and transactions that made this request wait. The workers of a parallel request wait for each other, and
/// SQL Server then names the session itself.
fn blockers<N, L>(request: &RequestPoint<N, L>) -> impl Iterator<Item = &ActivityWaitOwner> {
    let own = |owner: &ActivityWaitOwner| matches!(owner, ActivityWaitOwner::Session { id, .. } if *id == request.key.session.id);
    let owners = request.request_wait().into_iter().flat_map(|wait| &wait.owners);
    owners.filter(move |owner| owner.is_blocker() && !own(owner))
}

/// The session runs nothing and still has a transaction open, so nothing on the server will end it.
fn left_open<N, L>(row: &RequestPoint<N, L>) -> bool {
    row.key.request.is_none() && row.open_transactions.is_some_and(|open| open > 0)
}

fn current_wait<N, L>(request: &RequestPoint<N, L>) -> Option<Message> {
    if request.wait.is_none() {
        return Some(message!("view.unanswered.no_wait"));
    }
    let wait = request.request_wait()?;
    let (timed, time) = measured(wait.elapsed_ms);
    Some(message!("view.unanswered.current_wait", wait = wait.native_type.as_deref()?, timed = timed, time = time))
}

/// An unmeasured time stays out of the sentence. It is never shown as zero.
fn measured(elapsed: Option<culprit_model::Counter>) -> (MessageValue, MessageValue) {
    match elapsed {
        Some(elapsed) => (MessageValue::keyword("yes"), MessageValue::Duration(elapsed.get() as f64)),
        None => (MessageValue::keyword("no"), MessageValue::Text(String::new())),
    }
}

/// Which application, login and host a session belongs to, as far as the poll recorded one of them.
fn client(session: &str, client: Option<&ActivityClient>) -> Option<Message> {
    let client = client?.shown();
    let names = [&client.application, &client.user, &client.host];
    let [application, login, host] = names.map(|name| name.as_deref().filter(|name| !name.is_empty()));
    application.or(login).or(host)?;
    let known = |name: Option<&str>| MessageValue::keyword(if name.is_some() { "yes" } else { "no" });
    let shown = |name: Option<&str>| MessageValue::name(name.unwrap_or_default());
    Some(message!(
        "view.unanswered.client",
        session = session,
        has_application = known(application),
        application = shown(application),
        has_login = known(login),
        login = shown(login),
        has_host = known(host),
        host = shown(host)
    ))
}

#[cfg(test)]
mod tests;
