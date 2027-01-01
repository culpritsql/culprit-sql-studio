//! What the activity poll saw of a request, for an incident that no follow-up has explained. It names who waited, for
//! how long and for what, and the session that the server named as the blocker. It never guesses a cause.
use crate::{blocking::Waits, case::words};
use culprit_check_kit::{
    incident_limit::StandsStill,
    lock_advice::say_last_request_of_holder,
    own_signals::{OwnWords, SeenInPoll, Unexplained, measured, waited},
    request_policy::{LockWords, LongRequest, RequestPolicy},
};
use culprit_model::{
    AdviceDisclosure, Profile,
    derived_diagnosis::{DerivedClaimKind, DerivedUnseen},
    i18n::{Message, MessageValue},
    key, message,
    plan::ActivityClient,
    wait_resources::ObservedWaitResource,
    waits::{WaitClass, WaitMechanism},
};
use culprit_protocol::{
    ActivityCondition, ActivityWaitOwner, DiagnosticLifecycle, TransactionWaitOwner,
    activity::{
        ActivityFrameEvidence, ActivityLock, ChainReads, CodePhase, NativeSessionDetails, PreviousRequest,
        RequestPoint, SessionKind,
    },
    blocking::{WaitNode, WaitPlace, WaitPosition},
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::explanation::IncidentExplanation,
    recipes::{SharedTrigger, Trigger},
    wait_semantics::WaitRules,
};

/// Why the incident of a request was opened.
pub enum Trouble {
    /// A signal that only its engine has, with what that engine says about it.
    Own(OwnWords),
    Condition(ActivityCondition),
    /// The server had rows for the client, and the client took them slowly or not at all.
    Client,
}

/// Whether the poll that opened such an incident has its whole cause. A later answer then only adds to it.
pub fn poll_has_the_cause(trigger: Trigger) -> bool {
    trigger == Trigger::Shared(SharedTrigger::ClientWait)
}

/// An incident that nobody has explained, and what is known of the engine whose poll shows it.
#[derive(Clone, Copy)]
pub struct Unanswered<'a> {
    /// Whether the cause can still become known.
    pub case: Unexplained<'a>,
    pub profile: &'a Profile,
    pub wait_rules: &'a WaitRules,
    /// `None` if the engine has no words of its own.
    pub requests: Option<RequestPolicy>,
}

impl Unanswered<'_> {
    /// `answers` are what the server still said about the request and about those who blocked it when the wait was over.
    pub fn explain<N: NativeSessionDetails, L: ActivityLock, Source>(
        self,
        trouble: Trouble,
        seen: &SeenInPoll<'_, N, L, Source>,
        answers: ChainReads<'_, RequestPoint<N, L>>,
    ) -> IncidentExplanation {
        let everybody = Waits::for_anything(seen.frame.index(), seen.frame.sees_all(SessionKind::Waits));
        let place = everybody.place(&seen.request.key, self.profile);
        self.explain_at(&place, trouble, seen, answers)
    }

    /// `place` is where the request, or the session that blocked others, stood in this poll.
    fn explain_at<N: NativeSessionDetails, L: ActivityLock, Source>(
        self,
        place: &Place<'_, N, L>,
        trouble: Trouble,
        &SeenInPoll { frame, request }: &SeenInPoll<'_, N, L, Source>,
        answers: ChainReads<'_, RequestPoint<N, L>>,
    ) -> IncidentExplanation {
        let sought = match trouble {
            Trouble::Own(OwnWords::Whole(words)) => return *words,
            Trouble::Own(OwnWords::AroundTheWait { waited, action }) => Sought::Own { waited, action },
            Trouble::Client => return self.slow_client(request),
            Trouble::Condition(ActivityCondition::IdleBlocker) => return self.idle_blocker(frame, place, request),
            // A server that only counts who waits shows the session that they wait for, and none of them.
            Trouble::Condition(ActivityCondition::Blocked) if is_waited_for(place, request) => {
                return self.running_blocker(frame, place, request);
            }
            Trouble::Condition(ActivityCondition::Blocked) if request.waiting_on_lock == Some(true) => Sought::Lock,
            Trouble::Condition(ActivityCondition::Blocked) => Sought::Turn,
            Trouble::Condition(ActivityCondition::LongRunning) => Sought::End,
        };
        // The incident of a lock wait stands for everybody behind the same session.
        let on_lock = matches!(sought, Sought::Lock);
        let others = (on_lock && place.waiters > 1).then(|| waiting_for(frame, place)).flatten();
        // Somebody further down the chain can have taken another lock.
        let taken = on_lock && wanted(request).any(|resource| answers.names_taker_of(resource));
        let lock = on_lock.then(|| about_lock(request, answers, taken)).flatten();
        let mut words = self.words(sought, place, request, others, lock);
        if on_lock && !taken {
            say_last_of_head(place, &mut words);
        }
        if place.blocker.is_some()
            && let Some(missing) = cut_off(frame)
        {
            words.add_limitation(missing);
        }
        words
    }

    /// The server waited, and not the other way round. So the cause is known, and nobody has to look for it here.
    fn slow_client<N, L>(self, request: &RequestPoint<N, L>) -> IncidentExplanation {
        let session = request.key.session.id.as_str();
        let waited = waited(request, key!("view.unanswered.client_took_rows"));
        let affected = waited.into_iter().chain(client(session, request.client.as_ref()));
        let counts_its_work = request.request_counters.as_ref().is_some_and(StandsStill::can_judge);
        IncidentExplanation {
            victim_summary: paragraph(affected.collect()),
            claims: observed(vec![message!("view.unanswered.client_cause")]),
            limitations: (!counts_its_work)
                .then(|| message!("view.unanswered.client_between_polls"))
                .into_iter()
                .collect(),
            action: Some(message!("view.unanswered.action.client")),
            ..IncidentExplanation::default()
        }
    }

    /// The session needed nothing. Others waited for it, because it left a transaction open and ran nothing.
    fn idle_blocker<N: NativeSessionDetails, L: ActivityLock, Source>(
        self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        place: &Place<'_, N, L>,
        blocker: &RequestPoint<N, L>,
    ) -> IncidentExplanation {
        let session = blocker.key.session.id.as_str();
        let mut words = IncidentExplanation {
            victim_summary: waiting_for(frame, place),
            claims: observed(
                open_transaction(blocker).into_iter().chain(client(session, blocker.client.as_ref())).collect(),
            ),
            action: Some(self.close_transaction(session)),
            ..IncidentExplanation::default()
        };
        say_ran_last(blocker, place, &mut words);
        cut_off(frame).into_iter().for_each(|missing| words.add_limitation(missing));
        words
    }

    /// Others waited for this session, and it waited for nobody.
    fn running_blocker<N: NativeSessionDetails, L: ActivityLock, Source>(
        self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
        place: &Place<'_, N, L>,
        blocker: &RequestPoint<N, L>,
    ) -> IncidentExplanation {
        if left_open(blocker) {
            return self.idle_blocker(frame, place, blocker);
        }
        let session = blocker.key.session.id.as_str();
        IncidentExplanation {
            victim_summary: waiting_for(frame, place),
            claims: observed(state(blocker).into_iter().chain(client(session, blocker.client.as_ref())).collect()),
            limitations: [message!("view.unanswered.lock_cause", end = self.case.end())]
                .into_iter()
                .chain(cut_off(frame))
                .collect(),
            action: Some(message!("view.unanswered.action.blocker", session = session)),
            ..IncidentExplanation::default()
        }
    }

    /// First what helps those who wait now, if they may still wait. After it what keeps this from happening again.
    fn close_transaction(self, session: &str) -> Message {
        let now = self.end_session(session);
        let again = if now.is_empty() { "no" } else { "yes" };
        let find_out =
            message!("view.unanswered.action.idle_blocker", session = session, again = MessageValue::keyword(again));
        let prevent = self.profile.reporting.idle_in_transaction_prevention_advice.to_message();
        Message::paragraph(now.into_iter().chain([find_out, prevent]).collect())
    }

    /// The statement that ends this session, what that costs, and who may do it. Nothing if the wait is over, or if the
    /// engine can't end it by the name that the poll has for it.
    fn end_session(self, session: &str) -> Vec<Message> {
        if matches!(self.case.lifecycle, DiagnosticLifecycle::Resolved | DiagnosticLifecycle::Happened) {
            return Vec::new();
        }
        let (dialect, grammar) = (self.profile.dialect(), self.profile.grammar());
        let ends = |locks: LockWords| {
            let sql = dialect.end_session_advice(session)?;
            let sql = sql.render(AdviceDisclosure::Granted, dialect, grammar).ok()?;
            let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            let sql = MessageValue::name(sql.trim_end_matches(';'));
            Some(vec![
                message!("view.unanswered.action.end_session", session = session, sql = sql),
                (locks.end_session)(),
            ])
        };
        self.locks().and_then(ends).unwrap_or_default()
    }

    fn locks(self) -> Option<LockWords> {
        self.requests?.locks
    }
}

/// Nobody blocks this session, and the chain of those who wait ends with it.
fn is_waited_for<N, L>(place: &Place<'_, N, L>, request: &RequestPoint<N, L>) -> bool {
    let is_own = |root: &WaitNode<'_, RequestPoint<N, L>>| root.party.session().as_ref() == Some(&request.key.session);
    place.blocker.is_none() && place.waiters > 0 && place.root.as_ref().is_some_and(is_own)
}

/// One sentence after the other, all of them read from the server.
fn observed(details: Vec<Message>) -> Vec<(DerivedClaimKind, Message)> {
    paragraph(details).map(|said| (DerivedClaimKind::Observed, said)).into_iter().collect()
}

fn paragraph(sentences: Vec<Message>) -> Option<Message> {
    (!sentences.is_empty()).then(|| Message::paragraph(sentences))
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

/// What the answers still said about the lock. The statement that took it stands with its session, so no sentence
/// repeats it here.
struct AboutLock {
    object: Option<Message>,
    unknown: Option<Message>,
}

/// `None` if the answers say nothing about the lock.
fn about_lock<N, L>(
    request: &RequestPoint<N, L>,
    answers: ChainReads<'_, RequestPoint<N, L>>,
    taken: bool,
) -> Option<AboutLock> {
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

fn wanted<N, L>(request: &RequestPoint<N, L>) -> impl Iterator<Item = &ObservedWaitResource> {
    request.wait.iter().flat_map(|wait| &wait.identified_resources)
}

/// What the two start times say about the idle session at the end of the chain. They say nothing without both.
fn say_last_of_head<N, L>(place: &Place<'_, N, L>, words: &mut IncidentExplanation) {
    let head = place.root.as_ref().and_then(WaitNode::row).filter(|head| left_open(head));
    if let Some(head) = head.filter(|_| place.lock_start.is_some()) {
        say_ran_last(head, place, words);
    }
}

/// What an idle session ran last, and whether that can have taken the lock.
fn say_ran_last<N, L>(blocker: &RequestPoint<N, L>, place: &Place<'_, N, L>, words: &mut IncidentExplanation) {
    say_last_request_of_holder(words, place.lock_start, blocker.previous.as_ref().and_then(PreviousRequest::module));
}

/// How many sessions waited behind the same one, directly or through others, and which of them waited longest.
fn waiting_for<N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    place: &Place<'_, N, L>,
) -> Option<Message> {
    let ActivityWaitOwner::Session { id: session, .. } = &place.root.as_ref()?.party else { return None };
    let waiters = Some(place.waiters).filter(|waiters| *waiters > 0)?;
    let whole = frame.sees_all(SessionKind::Waits);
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
enum Sought {
    Lock,
    /// Another session blocked it, and not with a lock.
    Turn,
    /// Something that only its engine has.
    Own {
        waited: Option<Message>,
        action: Message,
    },
    /// It ran for long, and nothing says that it waited for one thing.
    End,
}

impl Unanswered<'_> {
    fn words<N, L>(
        self,
        sought: Sought,
        place: &Place<'_, N, L>,
        request: &RequestPoint<N, L>,
        others: Option<Message>,
        lock: Option<AboutLock>,
    ) -> IncidentExplanation {
        let who = client(&request.key.session.id, request.client.as_ref());
        let affected = sought.wanted(request).into_iter().chain(who).chain(others);
        let mut details = Vec::new();
        if matches!(sought, Sought::End) {
            details.extend(self.current_wait(request));
        }
        match &place.blocker {
            Some(blocker) => details.extend(self.blocked_by(blocker, place)),
            None if matches!(sought, Sought::Lock) => details.push(message!("view.unanswered.no_blocker")),
            None => {}
        }
        // What the answers still said about the lock is known, and only the rest is unknown.
        let (locked, unknown) = match lock {
            Some(lock) => (lock.object, lock.unknown),
            None => {
                let nothing = match sought {
                    Sought::End => message!("view.unanswered.long_request_cause", end = self.case.end()),
                    Sought::Lock => message!("view.unanswered.lock_cause", end = self.case.end()),
                    _ => self.case.cause(),
                };
                (None, Some(nothing))
            }
        };
        details.extend(locked);
        IncidentExplanation {
            victim_summary: paragraph(affected.collect()),
            claims: observed(details),
            limitations: unknown.into_iter().collect(),
            action: self.next_step(sought, place, request),
            ..IncidentExplanation::default()
        }
    }

    /// `None` if nobody can say where to look on this server.
    fn next_step<N, L>(self, sought: Sought, place: &Place<'_, N, L>, request: &RequestPoint<N, L>) -> Option<Message> {
        if let Some((session, seen)) = where_to_look(place) {
            return Some(match seen.filter(|row| left_open(row)) {
                Some(_) => self.close_transaction(session),
                None => message!("view.unanswered.action.blocker", session = session),
            });
        }
        let session = request.key.session.id.as_str();
        match sought {
            Sought::Own { action, .. } => Some(action),
            Sought::Lock => self.locks().map(|locks| (locks.holders)(session)),
            Sought::Turn | Sought::End => {
                let ran_long = matches!(sought, Sought::End);
                let long = LongRequest {
                    session,
                    is_compiling: ran_long && is_compiling(request),
                    ran_for_ms: request.elapsed_ms,
                    closer_look_found_it_gone: ran_long
                        && self.case.issue == Some(&DiagnosticAnalysisIssue::NativeContextGone),
                };
                self.requests.map(|own| (own.long_request)(long))
            }
        }
    }

    /// What a request that ran for long did at the moment of the poll. A server that doesn't name every kind of wait
    /// can't say that it waited for nothing.
    fn current_wait<N, L>(self, request: &RequestPoint<N, L>) -> Option<Message> {
        if request.wait.is_none() {
            let names_every_wait = self.requests.is_some_and(|own| own.names_every_wait);
            return match request.waiting_on_lock {
                Some(true) => None,
                _ if names_every_wait => Some(message!("view.unanswered.no_wait")),
                known => known.map(|_| message!("view.unanswered.no_lock_wait")),
            };
        }
        let wait = request.request_wait()?;
        let native = wait.native_type.as_deref()?;
        // Some servers list the use of a CPU among the waits.
        if self.wait_rules.class(native) == Some(WaitClass::Cpu) {
            return Some(message!("view.unanswered.on_cpu", wait = native));
        }
        let (timed, time) = measured(wait.elapsed_ms);
        if self.wait_rules.mechanism(native) == Some(WaitMechanism::ClientResultOutput) {
            return Some(message!("view.unanswered.at_its_client", wait = native, timed = timed, time = time));
        }
        Some(message!("view.unanswered.current_wait", wait = native, timed = timed, time = time))
    }

    /// What the server named as the blocker, and what the poll shows of that session. If it waited itself, the trouble
    /// doesn't begin with it.
    fn blocked_by<N, L>(self, blocker: &WaitNode<'_, RequestPoint<N, L>>, place: &Place<'_, N, L>) -> Vec<Message> {
        let id = match &blocker.party {
            ActivityWaitOwner::Session { id, .. } => id.as_str(),
            ActivityWaitOwner::Transaction { native_id, owner } => {
                return self.transaction(*owner, native_id, blocker.unseen.as_ref());
            }
            ActivityWaitOwner::Unknown { .. } => return Vec::new(),
        };
        let mut words = vec![message!("view.unanswered.blocker", session = id)];
        if blocker.position != WaitPosition::Waits {
            words.extend(self.session(id, blocker));
            return words;
        }
        words.push(queued(id, place.behind.as_ref()));
        if let Some(behind @ ActivityWaitOwner::Transaction { native_id, owner }) = &place.behind {
            let root = place.root.as_ref().filter(|root| root.party == *behind);
            words.extend(self.transaction(*owner, native_id, root.and_then(|root| root.unseen.as_ref())));
        }
        words.extend(client(id, blocker.row().and_then(|row| row.client.as_ref())));
        if let Some(root) = &place.root
            && let ActivityWaitOwner::Session { id, .. } = &root.party
        {
            if root.position == WaitPosition::End {
                words.push(message!("view.unanswered.chain_head", session = id.as_str()));
            }
            words.extend(self.session(id, root));
        }
        words
    }

    /// What blocked somebody, if the server named a transaction and no session. A running one belongs to a session.
    fn transaction(self, owner: TransactionWaitOwner, id: &str, unseen: Option<&DerivedUnseen>) -> Vec<Message> {
        let without_session = match owner {
            TransactionWaitOwner::Active => {
                let blocked = message!("view.unanswered.blocker_open_transaction", id = MessageValue::name(id));
                let right = unseen.and_then(|why| self.right_to_see(why));
                return [blocked].into_iter().chain(unseen.map(words::not_shown)).chain(right).collect();
            }
            TransactionWaitOwner::Orphaned => "orphaned",
            TransactionWaitOwner::Recovery => "recovery",
            TransactionWaitOwner::Prepared => "other",
        };
        vec![message!("view.unanswered.blocker_transaction", owner = MessageValue::keyword(without_session))]
    }

    /// Which right would show what the poll didn't, if a missing right can be the reason.
    fn right_to_see(self, unseen: &DerivedUnseen) -> Option<Message> {
        self.locks().filter(|_| unseen.may_lack_a_right()).map(|locks| (locks.all_sessions)())
    }

    /// What a session did at the moment of the poll, and to whom it belongs.
    fn session<N, L>(self, id: &str, node: &WaitNode<'_, RequestPoint<N, L>>) -> Vec<Message> {
        let Some(row) = node.row() else {
            let Some(why) = node.unseen.as_ref().filter(|why| why.may_lack_a_right()) else {
                return vec![message!("view.unanswered.blocker_unseen", session = id)];
            };
            let hidden = match why {
                DerivedUnseen::Withheld { .. } => words::not_shown(why),
                _ => message!("view.unanswered.blocker_not_visible", session = id),
            };
            return [hidden].into_iter().chain(self.right_to_see(why)).collect();
        };
        state(row).into_iter().chain(client(id, row.client.as_ref())).collect()
    }
}

impl Sought {
    fn wanted<N, L>(&self, request: &RequestPoint<N, L>) -> Option<Message> {
        match self {
            Self::End => {
                let session = request.key.session.id.as_str();
                let (timed, time) = measured(request.elapsed_ms);
                Some(message!("view.unanswered.long_request", session = session, timed = timed, time = time))
            }
            Self::Lock => waited(request, key!("view.unanswered.lock")),
            Self::Turn => waited(request, key!("view.unanswered.blocked")),
            Self::Own { waited, .. } => waited.clone(),
        }
    }
}

fn is_compiling<N, L>(request: &RequestPoint<N, L>) -> bool {
    request.code.as_ref().is_some_and(|code| code.phase == CodePhase::Compiling)
}

fn queued(session: &str, behind: Option<&ActivityWaitOwner>) -> Message {
    let (named, blocker) = match behind {
        Some(ActivityWaitOwner::Session { id, .. }) => ("yes", id.as_str()),
        _ => ("no", ""),
    };
    message!(
        "view.unanswered.blocker_waited",
        session = session,
        named = MessageValue::keyword(named),
        blocker = blocker
    )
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
fn state<N, L>(row: &RequestPoint<N, L>) -> Vec<Message> {
    if left_open(row) {
        return open_transaction(row).into();
    }
    let state = if row.key.request.is_some() { "running" } else { "idle" };
    let session = row.key.session.id.as_str();
    vec![message!("view.unanswered.blocker_state", session = session, state = MessageValue::keyword(state))]
}

/// For how long the session ran nothing while its transaction stayed open, when that began, and what follows from it.
fn open_transaction<N, L>(row: &RequestPoint<N, L>) -> [Message; 2] {
    let idle_ms = row.session_context.as_ref().and_then(|context| context.last_request_end_age_ms);
    let (idle, idle_time) = measured(idle_ms);
    let (begun, age) = measured(row.transaction_age_ms);
    let left = message!(
        "view.unanswered.idle_blocker",
        session = row.key.session.id.as_str(),
        idle = idle,
        idle_time = idle_time,
        begun = begun,
        age = age
    );
    [left, message!("view.unanswered.locks_stay")]
}

/// The session runs nothing and still has a transaction open, so nothing on the server will end it.
fn left_open<N, L>(row: &RequestPoint<N, L>) -> bool {
    row.key.request.is_none() && row.open_transactions.is_some_and(|open| open > 0)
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
