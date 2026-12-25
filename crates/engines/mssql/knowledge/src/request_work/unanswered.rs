//! What the activity poll saw of a request, for an incident that no follow-up has explained. It names who waited, for
//! how long and for what, and the session that SQL Server named as the blocker. It never guesses a cause.
use super::page_waits::report::incident::{observed, unexplained, wait_end};
use crate::diagnostic_signal::MssqlDiagnosticSignal;
use culprit_check_kit::lock_advice::last_request_of_holder;
use culprit_model::{
    Result,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    key, message,
    plan::ActivityClient,
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    ActivityCondition, ActivityWaitOwner, DiagnosticLifecycle, TransactionWaitOwner,
    activity::{
        ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityLock, LockTaker, NativeSessionDetails,
        PreviousRequest, RequestPoint,
    },
    blocking::{WaitNode, WaitPlace, WaitPosition},
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::explanation::IncidentExplanation,
};

/// Why the incident of a request was opened.
#[derive(Clone, Copy)]
pub enum Trouble<'a> {
    Wait(&'a MssqlDiagnosticSignal),
    Condition(Option<ActivityCondition>),
}

/// `lifecycle` and `issue` say whether the cause can still become known. `place` is where the request, or the session
/// that blocked others, stood in this poll. `answers` are what SQL Server still said about them when the wait was over.
pub fn explain<N: NativeSessionDetails, L: ActivityLock, Source>(
    trouble: Trouble<'_>,
    lifecycle: DiagnosticLifecycle,
    issue: Option<&DiagnosticAnalysisIssue>,
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    place: &Place<'_, N, L>,
    request: &RequestPoint<N, L>,
    answers: Option<&Answers<N, L>>,
) -> Result<IncidentExplanation> {
    let sought = match trouble {
        Trouble::Wait(MssqlDiagnosticSignal::RequestMemory { .. }) => Sought::Memory,
        Trouble::Wait(MssqlDiagnosticSignal::CompilationAdmission { .. }) => Sought::Compilation,
        Trouble::Wait(MssqlDiagnosticSignal::WorkerStarvation { .. }) => Sought::Worker,
        Trouble::Wait(MssqlDiagnosticSignal::LogRateGovernance { .. }) => Sought::LogRate,
        Trouble::Wait(page) => return unexplained(frame, request, page, lifecycle, issue),
        Trouble::Condition(Some(ActivityCondition::Blocked)) if request.waiting_on_lock == Some(true) => Sought::Lock,
        Trouble::Condition(Some(ActivityCondition::Blocked)) => Sought::Turn,
        Trouble::Condition(Some(ActivityCondition::LongRunning)) => Sought::End,
        Trouble::Condition(Some(ActivityCondition::IdleBlocker)) => return Ok(idle_blocker(frame, place, request)),
        Trouble::Condition(None) => return Ok(IncidentExplanation::default()),
    };
    // The incident of a lock wait stands for everybody behind the same session.
    let others = (sought == Sought::Lock && place.waiters > 1).then(|| waiting_for(frame, place)).flatten();
    let answers = answers.filter(|_| sought == Sought::Lock);
    let taken = answers.is_some_and(|answers| knows_taker(request, answers));
    let lock = answers.and_then(|answers| about_lock(request, answers, taken));
    let mut words = sought.words(wait_end(issue, lifecycle), place, request, others, lock);
    if sought == Sought::Lock
        && !taken
        && let Some((kind, last)) = last_of_head(place)
    {
        words.say(kind, last);
    }
    if place.blocker.is_some()
        && let Some(missing) = cut_off(frame)
    {
        words.add_limitation(missing);
    }
    Ok(words)
}

/// A poll that has only some of the sessions can lack one that matters here.
fn cut_off<N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
) -> Option<Message> {
    let (shown, all) = frame.native().cut_off()?;
    let digits = |count: u32| MessageValue::Digits(count.to_string());
    Some(message!("view.unanswered.cut_off", shown = digits(shown), all = digits(all)))
}

type Place<'a, N, L> = WaitPlace<'a, RequestPoint<N, L>>;
type Answers<N, L> = ActivityBlockingFocusResult<RequestPoint<N, L>>;

/// What the answers still said about the lock. The statement that took it stands with its session, so no sentence
/// repeats it here.
struct AboutLock {
    object: Option<Message>,
    unknown: Option<Message>,
}

/// `None` if the answers say nothing about the lock.
fn about_lock<N, L>(request: &RequestPoint<N, L>, answers: &Answers<N, L>, taken: bool) -> Option<AboutLock> {
    let object = wanted(request).find_map(|resource| answers.object_behind(resource));
    let unknown = match (object, taken) {
        (None, false) => return None,
        (None, true) => Some(message!("view.unanswered.lock_object_unknown")),
        (Some(_), false) => Some(message!("view.unanswered.lock_taker_unknown")),
        (Some(_), true) => None,
    };
    let object = object.map(|object| {
        message!(
            "view.unanswered.locked_object",
            session = request.key.session.id.as_str(),
            object = MessageValue::name(&object.name),
            has_index = MessageValue::keyword(if object.index.is_some() { "yes" } else { "no" }),
            index = MessageValue::name(object.index.as_deref().unwrap_or_default())
        )
    });
    Some(AboutLock { object, unknown })
}

/// Somebody further down the chain can have taken another lock.
fn knows_taker<N, L>(request: &RequestPoint<N, L>, answers: &Answers<N, L>) -> bool {
    answers.answers.iter().any(|answer| {
        let is_known = !matches!(answer.lock, None | Some(LockTaker::Unknown { .. }));
        is_known && answer.held.as_ref().is_some_and(|held| wanted(request).any(|resource| *resource == held.resource))
    })
}

fn wanted<N, L>(request: &RequestPoint<N, L>) -> impl Iterator<Item = &ObservedWaitResource> {
    request.wait.iter().flat_map(|wait| &wait.identified_resources)
}

/// The session needed nothing. Others waited for it, because it left a transaction open and ran nothing.
fn idle_blocker<N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    place: &Place<'_, N, L>,
    blocker: &RequestPoint<N, L>,
) -> IncidentExplanation {
    let session = blocker.key.session.id.as_str();
    let details = std::iter::once(open_transaction(blocker)).chain(client(session, blocker.client.as_ref()));
    let mut words = IncidentExplanation {
        victim_summary: waiting_for(frame, place),
        claims: vec![(DerivedClaimKind::Observed, Message::paragraph(details.collect()))],
        action: Some(message!("view.unanswered.action.idle_blocker", session = session)),
        ..IncidentExplanation::default()
    };
    let (kind, last) = ran_last(blocker, place);
    words.say(kind, last);
    cut_off(frame).into_iter().for_each(|missing| words.add_limitation(missing));
    words
}

/// What the two start times say about the idle session at the end of the chain. They say nothing without both.
fn last_of_head<N, L>(place: &Place<'_, N, L>) -> Option<(Option<DerivedClaimKind>, Message)> {
    let head = place.root.as_ref().and_then(WaitNode::row).filter(|head| left_open(head))?;
    place.lock_start.is_some().then(|| ran_last(head, place))
}

/// What an idle session ran last, and whether that can have taken the lock.
fn ran_last<N, L>(blocker: &RequestPoint<N, L>, place: &Place<'_, N, L>) -> (Option<DerivedClaimKind>, Message) {
    last_request_of_holder(place.lock_start, blocker.previous.as_ref().and_then(PreviousRequest::module))
}

/// How many sessions waited behind the same one, directly or through others, and which of them waited longest.
fn waiting_for<N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    place: &Place<'_, N, L>,
) -> Option<Message> {
    let ActivityWaitOwner::Session { id: session, .. } = &place.root.as_ref()?.party else { return None };
    let waiters = Some(place.waiters).filter(|waiters| *waiters > 0)?;
    let whole = frame.read_complete() && frame.native().coverage.fully_observed();
    let mut words = vec![message!(
        "view.unanswered.idle_waiters",
        session = session.as_str(),
        n = waiters,
        count = MessageValue::Digits(waiters.to_string()),
        whole = MessageValue::keyword(if whole { "yes" } else { "no" })
    )];
    let timed = |row: &&RequestPoint<N, L>| Some(row.wait.as_ref()?.elapsed_ms?.get());
    if let Some((row, elapsed)) = place.longest.and_then(|row| Some((row, timed(&row)?))) {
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
    fn words<N, L>(
        self,
        end: MessageValue,
        place: &Place<'_, N, L>,
        request: &RequestPoint<N, L>,
        others: Option<Message>,
        lock: Option<AboutLock>,
    ) -> IncidentExplanation {
        let who = client(&request.key.session.id, request.client.as_ref());
        let affected: Vec<_> = self.waited(request).into_iter().chain(who).chain(others).collect();
        let victim_summary = (!affected.is_empty()).then(|| Message::paragraph(affected));
        let mut details = Vec::new();
        if self == Self::End {
            details.extend(current_wait(request));
        }
        match &place.blocker {
            Some(blocker) => details.extend(blocked_by(blocker, place)),
            None if self == Self::Lock => details.push(message!("view.unanswered.no_blocker")),
            None => {}
        }
        // What the answers still said about the lock is known, and only the rest is unknown.
        let (locked, unknown) = match lock {
            Some(lock) => (lock.object, lock.unknown),
            None => {
                let nothing = match self {
                    Self::End => message!("view.unanswered.long_request_cause", end = end),
                    Self::Lock => message!("view.unanswered.lock_cause", end = end),
                    _ => message!("view.page_waits.unexplained.cause", end = end),
                };
                (None, Some(nothing))
            }
        };
        details.extend(locked);
        IncidentExplanation {
            victim_summary,
            claims: observed(details),
            limitations: unknown.into_iter().collect(),
            action: Some(self.next_step(place)),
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

    fn next_step<N, L>(self, place: &Place<'_, N, L>) -> Message {
        if let Some((session, seen)) = where_to_look(place) {
            return if seen.is_some_and(left_open) {
                message!("view.unanswered.action.idle_blocker", session = session)
            } else {
                message!("view.unanswered.action.blocker", session = session)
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

/// What SQL Server named as the blocker, and what the poll shows of that session. If it waited itself, the trouble
/// doesn't begin with it.
fn blocked_by<N, L>(blocker: &WaitNode<'_, RequestPoint<N, L>>, place: &Place<'_, N, L>) -> Vec<Message> {
    let id = match &blocker.party {
        ActivityWaitOwner::Session { id, .. } => id.as_str(),
        ActivityWaitOwner::Transaction { owner, .. } => return vec![transaction(*owner)],
        ActivityWaitOwner::Unknown { .. } => return Vec::new(),
    };
    let mut words = vec![message!("view.unanswered.blocker", session = id)];
    if blocker.position != WaitPosition::Waits {
        words.extend(session(id, blocker));
        return words;
    }
    words.extend(queued(id, place.behind.as_ref()));
    words.extend(client(id, blocker.row().and_then(|row| row.client.as_ref())));
    if let Some(root) = &place.root
        && let ActivityWaitOwner::Session { id, .. } = &root.party
    {
        if root.position == WaitPosition::End {
            words.push(message!("view.unanswered.chain_head", session = id.as_str()));
        }
        words.extend(session(id, root));
    }
    words
}

/// What a session did at the moment of the poll, and to whom it belongs.
fn session<N, L>(id: &str, node: &WaitNode<'_, RequestPoint<N, L>>) -> Vec<Message> {
    let Some(row) = node.row() else {
        // SQL Server names a blocker by its number, also if this login can't see the session. Only the login time is
        // missing then.
        let visible = node.party.has_causal_identity();
        return vec![if visible {
            message!("view.unanswered.blocker_unseen", session = id)
        } else {
            message!("view.unanswered.blocker_not_visible", session = id)
        }];
    };
    std::iter::once(state(row)).chain(client(id, row.client.as_ref())).collect()
}

fn queued(session: &str, behind: Option<&ActivityWaitOwner>) -> Vec<Message> {
    let (named, blocker) = match behind {
        Some(ActivityWaitOwner::Session { id, .. }) => ("yes", id.as_str()),
        _ => ("no", ""),
    };
    let mut words = vec![message!(
        "view.unanswered.blocker_waited",
        session = session,
        named = MessageValue::keyword(named),
        blocker = blocker
    )];
    if let Some(ActivityWaitOwner::Transaction { owner, .. }) = behind {
        words.push(transaction(*owner));
    }
    words
}

/// The session that has to change something, and its row. A session that only waited isn't the place to look.
fn where_to_look<'p, 'a, N, L>(place: &'p Place<'a, N, L>) -> Option<(&'p str, Option<&'a RequestPoint<N, L>>)> {
    let blocker = place.blocker.as_ref()?;
    let node = if blocker.position == WaitPosition::Waits { place.root.as_ref()? } else { blocker };
    match &node.party {
        ActivityWaitOwner::Session { id, .. } => Some((id, node.row())),
        ActivityWaitOwner::Transaction { .. } | ActivityWaitOwner::Unknown { .. } => None,
    }
}

/// What a session did at the moment of the poll.
fn state<N, L>(row: &RequestPoint<N, L>) -> Message {
    if left_open(row) {
        return open_transaction(row);
    }
    let state = if row.key.request.is_some() { "running" } else { "idle" };
    let session = row.key.session.id.as_str();
    message!("view.unanswered.blocker_state", session = session, state = MessageValue::keyword(state))
}

/// For how long the session ran nothing while its transaction stayed open, and when that began.
fn open_transaction<N, L>(row: &RequestPoint<N, L>) -> Message {
    let idle_ms = row.session_context.as_ref().and_then(|context| context.last_request_end_age_ms);
    let (idle, idle_time) = measured(idle_ms);
    let (begun, age) = measured(row.transaction_age_ms);
    message!(
        "view.unanswered.idle_blocker",
        session = row.key.session.id.as_str(),
        idle = idle,
        idle_time = idle_time,
        begun = begun,
        age = age
    )
}

fn transaction(owner: TransactionWaitOwner) -> Message {
    let owner = MessageValue::keyword(match owner {
        TransactionWaitOwner::Orphaned => "orphaned",
        TransactionWaitOwner::Recovery => "recovery",
        TransactionWaitOwner::Active | TransactionWaitOwner::Prepared => "other",
    });
    message!("view.unanswered.blocker_transaction", owner = owner)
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
