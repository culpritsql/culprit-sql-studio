//! What the activity poll saw of a request, for an incident that no follow-up has explained. It names who waited, for
//! how long and for what, and the session that SQL Server named as the blocker. It never guesses a cause.
use super::page_waits::report::incident::{unexplained, wait_end};
use crate::{activity::waits::COMPILATION_ADMISSION_WAIT, diagnostic_signal::MssqlDiagnosticSignal};
use culprit_model::{
    Result,
    i18n::{Message, MessageValue},
    key, message,
    plan::ActivityClient,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, ActivityWaitOwner, DiagnosticLifecycle, TransactionWaitOwner,
    activity::{ActivityFrameEvidence, ActivityLock, CodeContent, NativeSessionDetails, RequestCode, RequestPoint},
    blocking::{Blocking, BlockingChain},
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
    let blocker = Blocker::of(frame, chains, request);
    Ok(sought.words(wait_end(issue, lifecycle), blocker, request))
}

/// What a reader has to know about a request whose text SQL Server named, but no statement in it. Only the wait, the
/// command and the text say what it was doing.
pub fn without_statement<N, L>(request: &RequestPoint<N, L>) -> Option<Message> {
    let code = request.code.as_ref()?;
    let wait = request.wait.as_ref().and_then(|wait| wait.native_type.as_deref());
    let doing = if wait == Some(COMPILATION_ADMISSION_WAIT) {
        message!("view.unanswered.no_statement.compiling")
    } else if has_ended(request.command.as_deref(), wait, code) {
        message!("view.unanswered.no_statement.ended")
    } else {
        message!("view.unanswered.no_statement.unknown")
    };
    Some(Message::paragraph(std::iter::once(doing).chain(named_code(code)).collect()))
}

/// What a request ran showed its statements before in every measured row like these: a procedure that awaits its next
/// command, and a text sent with its parameters (its handle begins with 04) that still waits for a page. A batch can
/// await a command before its first statement too.
fn has_ended(command: Option<&str>, wait: Option<&str>, code: &RequestCode) -> bool {
    match command {
        Some("AWAITING COMMAND") => matches!(code.content, CodeContent::Module { .. }),
        Some("EXECUTE") => {
            code.identity.handle().starts_with("04") && wait.is_some_and(|wait| wait.starts_with("PAGELATCH_"))
        }
        _ => false,
    }
}

/// The procedure that the request ran, or that the SQL shown with it is the whole batch.
pub fn named_code(code: &RequestCode) -> Option<Message> {
    match &code.content {
        CodeContent::Batch { text } if text.is_available() => Some(message!("view.unanswered.no_statement.batch")),
        CodeContent::Batch { .. } | CodeContent::Unknown => None,
        CodeContent::Module { name: Some(name), .. } => {
            Some(message!("view.unanswered.no_statement.module", module = MessageValue::name(name)))
        }
        CodeContent::Module { object, name: None } => {
            let digits = |id: Option<&String>| id.cloned().map(MessageValue::Digits);
            Some(message!(
                "view.unanswered.no_statement.unnamed_module",
                object = digits(Some(&object.id))?,
                database = digits(object.qualifiers.get("database_id"))?
            ))
        }
    }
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
        .flat_map(|waiter| waiter.owner.as_ref().map_or(&[][..], |owner| recorded(frame, owner)))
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
    fn words<Q, N, L>(
        self,
        end: MessageValue,
        blocker: Option<Blocker<'_, RequestPoint<N, L>>>,
        request: &RequestPoint<N, L>,
    ) -> IncidentExplanation<Q> {
        let who = client(&request.key.session.id, request.client.as_ref());
        let affected: Vec<_> = self.waited(request).into_iter().chain(who).collect();
        let victim_summary = (!affected.is_empty()).then(|| Message::paragraph(affected));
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
        if let Some((session, seen)) = blocker.and_then(Blocker::place_to_look) {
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

/// What SQL Server named as the blocker, with the row of the same poll that shows this session.
enum Blocker<'a, Row> {
    Session { id: &'a str, seen: Option<&'a Row>, queued: Option<Queued<'a, Row>> },
    Transaction(TransactionWaitOwner),
}

/// The blocker was itself waiting, so the trouble doesn't begin with it.
struct Queued<'a, Row> {
    /// What it waited for, if SQL Server named only one.
    behind: Option<&'a ActivityWaitOwner>,
    /// The session where the chain begins, if the poll shows one that waited for nobody.
    head: Option<&'a Row>,
}

impl<'a, N: NativeSessionDetails, L: ActivityLock> Blocker<'a, RequestPoint<N, L>> {
    fn of<Source, Lock>(
        frame: &ActivityFrameEvidence<'a, RequestPoint<N, L>, Source>,
        chains: Option<&Blocking<Lock>>,
        request: &'a RequestPoint<N, L>,
    ) -> Option<Self> {
        blockers(request).find_map(|owner| match owner {
            ActivityWaitOwner::Session { id, .. } => {
                let rows = recorded(frame, owner);
                Some(Self::Session { id, seen: shown(rows), queued: Queued::of(frame, chains, owner, rows) })
            }
            ActivityWaitOwner::Transaction { owner, .. } => Some(Self::Transaction(*owner)),
            ActivityWaitOwner::Unknown { .. } => None,
        })
    }
}

impl<'a, N: NativeSessionDetails, L: ActivityLock> Queued<'a, RequestPoint<N, L>> {
    fn of<Source, Lock>(
        frame: &ActivityFrameEvidence<'a, RequestPoint<N, L>, Source>,
        chains: Option<&Blocking<Lock>>,
        blocker: &ActivityWaitOwner,
        rows: &[&'a RequestPoint<N, L>],
    ) -> Option<Self> {
        let first = rows.iter().find_map(|row| blockers(row).next())?;
        let only = rows.iter().flat_map(|row| blockers(row)).all(|owner| owner == first);
        let waits = |chain: &&BlockingChain<Lock>| {
            chain.tree.descendants().iter().any(|waiter| waiter.owner.as_ref() == Some(blocker))
        };
        let mut chains = chains.into_iter().flat_map(|chains| &chains.chains).filter(waits);
        // Sessions that wait for each other in a circle have no head, and the chain then starts with one of them.
        let head = chains.next().filter(|_| chains.next().is_none()).and_then(|chain| {
            let rows = recorded(frame, chain.tree.owner.as_ref()?);
            let free = |row: &&RequestPoint<N, L>| {
                row.blocking_status == ActivityBlockingStatus::Known && blockers(row).next().is_none()
            };
            shown(rows).filter(|_| rows.iter().all(free))
        });
        Some(Self { behind: only.then_some(first), head })
    }
}

impl<'a, N, L> Blocker<'a, RequestPoint<N, L>> {
    fn words(&self) -> Vec<Message> {
        match self {
            Self::Session { id, seen, queued } => {
                let mut words = vec![message!("view.unanswered.blocker", session = *id)];
                match queued {
                    Some(queued) => words.extend(queued.words(id)),
                    None => words.extend(seen.map(state)),
                }
                words.extend(client(id, seen.and_then(|row| row.client.as_ref())));
                if let Some(head) = queued.as_ref().and_then(|queued| queued.head) {
                    let session = head.key.session.id.as_str();
                    words.extend([message!("view.unanswered.chain_head", session = session), state(head)]);
                    words.extend(client(session, head.client.as_ref()));
                }
                words
            }
            Self::Transaction(owner) => vec![transaction(*owner)],
        }
    }

    /// The session that has to change something, and its row. A session that only waited isn't the place to look.
    fn place_to_look(&self) -> Option<(&'a str, Option<&'a RequestPoint<N, L>>)> {
        match self {
            Self::Session { id, seen, queued: None } => Some((*id, *seen)),
            Self::Session { queued: Some(queued), .. } => {
                queued.head.map(|head| (head.key.session.id.as_str(), Some(head)))
            }
            Self::Transaction(_) => None,
        }
    }
}

impl<Row> Queued<'_, Row> {
    fn words(&self, session: &str) -> Vec<Message> {
        let (named, blocker) = match self.behind {
            Some(ActivityWaitOwner::Session { id, .. }) => ("yes", id.as_str()),
            _ => ("no", ""),
        };
        let mut words = vec![message!(
            "view.unanswered.blocker_waited",
            session = session,
            named = MessageValue::keyword(named),
            blocker = blocker
        )];
        if let Some(ActivityWaitOwner::Transaction { owner, .. }) = self.behind {
            words.push(transaction(*owner));
        }
        words
    }
}

/// What a session did at the moment of the poll.
fn state<N, L>(row: &RequestPoint<N, L>) -> Message {
    let state = match (left_open(row), row.key.request.is_some()) {
        (true, _) => "open",
        (_, true) => "running",
        _ => "idle",
    };
    let session = row.key.session.id.as_str();
    message!("view.unanswered.blocker_state", session = session, state = MessageValue::keyword(state))
}

fn transaction(owner: TransactionWaitOwner) -> Message {
    let owner = MessageValue::keyword(match owner {
        TransactionWaitOwner::Orphaned => "orphaned",
        TransactionWaitOwner::Recovery => "recovery",
        TransactionWaitOwner::Active | TransactionWaitOwner::Prepared => "other",
    });
    message!("view.unanswered.blocker_transaction", owner = owner)
}

/// The rows of a session in this poll. There is none if the poll can't tell the session from an earlier one.
fn recorded<'f, 'a, N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &'f ActivityFrameEvidence<'a, RequestPoint<N, L>, Source>,
    owner: &ActivityWaitOwner,
) -> &'f [&'a RequestPoint<N, L>] {
    let session = owner.session().filter(|session| !frame.session_generation_is_disqualified(session));
    session.and_then(|session| frame.index().by_session().get(&session)).map_or(&[], Vec::as_slice)
}

/// The row that says what a session did: that of its request, if it had one.
fn shown<'a, N, L>(rows: &[&'a RequestPoint<N, L>]) -> Option<&'a RequestPoint<N, L>> {
    rows.iter().find(|row| row.key.request.is_some()).or(rows.first()).copied()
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
