//! What a case says about one participant, one statement or one wait, sentence by sentence. The command line and the tools
//! print these. The app has the same messages.
use super::looks::waiters;
use crate::{blocking::transaction_name, work_share::kind};
use culprit_check_kit::presentation::statement::how_to_find_the_name;
use culprit_model::{
    ClientName, Counter, LocalizedText, NativeQueryIdentity, Unit,
    derived_diagnosis::{
        AnsweredStatementKind, DerivedAttributionStatus as Status, DerivedClaimKind, DerivedLockBasis,
        DerivedObjectKind, DerivedPartKind, DerivedParticipantRole as Role, DerivedPlanLink, DerivedSessionState,
        DerivedUnseen, DerivedWaitBasis, PreparedTransaction,
    },
    finding::Confidence,
    i18n::{Message, MessageValue},
    message,
    workload::{
        family::{StatementFamily, WorkExtent},
        share::{RecordedShare, StorageWork},
    },
};
use culprit_protocol::{
    ActivityWaitOwner, UnknownWaitOwner,
    activity::CountedWaiters,
    blocking::{ClientWait, Contended, KnownClient},
    derived_diagnosis::{
        DerivedCase, DerivedClaim, DerivedConfidence, DerivedImpact, DerivedWaiting, ListedMember,
        participants::{
            DerivedActor, DerivedHistoryMatch, DerivedHolding, DerivedInnerLock, DerivedNarrowing, DerivedPartProof,
            DerivedParticipant, DerivedParticipantStatement as Statement, DerivedParticipants, DerivedReason,
            DerivedRelation, DerivedSharedWait, DerivedSighting, DerivedSmallHolders, DerivedStatement,
            DerivedStatementIdentity, DerivedStatementProof, DerivedStatementSupport, DerivedUnproven,
            DerivedWaitBlocker, DerivedWaitEdge, DerivedWhen, HeldAmount, HeldUnit, ResponsiblePart,
        },
    },
};
use std::collections::BTreeSet;

fn duration(elapsed: Counter) -> MessageValue {
    MessageValue::Duration(elapsed.get() as f64)
}

/// What a sentence of the case may be used for. Every view shows it with the sentence.
pub fn claim(claim: &DerivedClaim) -> Message {
    let kind = match claim.kind {
        DerivedClaimKind::Observed => message!("view.case.claim.observed"),
        DerivedClaimKind::Supports => message!("view.case.claim.supports"),
        DerivedClaimKind::Hypothesis => message!("view.case.claim.hypothesis"),
    };
    message!("view.case.said", kind = kind, text = claim.text.message())
}

/// How sure the answer is, and why.
pub fn confidence(confidence: &DerivedConfidence) -> Vec<Message> {
    let level = MessageValue::keyword(match confidence.level {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    });
    let reasons = confidence.reasons.iter().map(LocalizedText::message);
    std::iter::once(message!("view.case.confidence", level = level)).chain(reasons).collect()
}

/// For a view that shows the sessions or the statement itself: who is responsible, why nobody can say more, and what may
/// explain it. Nothing if the case names nobody.
pub fn in_short(case: &DerivedCase) -> Vec<Message> {
    let named = &case.participants;
    if named.entries.is_empty() && named.parts.is_empty() {
        return Vec::new();
    }
    let headline = case.headline.iter().map(LocalizedText::message);
    let parts = named.parts.iter().flat_map(|part| responsible_part(part, named));
    let reasons = case.confidence.reasons.iter().map(LocalizedText::message);
    headline.chain(parts).chain(reasons).chain(case.claims.iter().map(claim)).collect()
}

/// How many waited at once and for how long, and of which recorded work it did most. Nothing if neither is known.
pub fn impact(impact: &DerivedImpact) -> Vec<Message> {
    let waited = impact.waiting.iter().flat_map(waiting);
    let shares = || impact.shares.iter().chain(&impact.over_day);
    let any = |holds: fn(&RecordedShare) -> bool| shares().any(holds);
    let lost = any(|share| [share.own_extent, share.whole_extent].contains(&WorkExtent::AtLeast));
    let limits = [
        lost.then(|| message!("view.case.impact.lost")),
        any(|share| share.also_in_callers).then(|| message!("view.case.impact.in_callers")),
    ];
    waited.chain(shares().flat_map(recorded_share)).chain(limits.into_iter().flatten()).collect()
}

/// A share always stands with both amounts, because a large part of very little is little.
fn recorded_share(share: &RecordedShare) -> Vec<Message> {
    let amount = |amount: f64| match share.measure.unit() {
        Unit::Ms => MessageValue::Duration(amount),
        _ => MessageValue::Count(amount),
    };
    let had = message!(
        "view.case.impact.share",
        from = MessageValue::Timestamp(share.from.clone()),
        until = MessageValue::Timestamp(share.until.clone()),
        share = MessageValue::Percent(share.ratio()),
        of = message!("check.work_share.of", of = MessageValue::keyword(kind(share.measure))),
        own = amount(share.own),
        whole = amount(share.whole)
    );
    let calls = share.calls.zip(share.per_call()).map(|(calls, each)| {
        message!("view.case.impact.calls", calls = MessageValue::Count(calls), each = amount(each))
    });
    let read = (share.periods < share.expected_periods)
        .then(|| message!("view.case.impact.periods", read = share.periods, all = share.expected_periods));
    std::iter::once(had).chain(calls).chain(read).chain(whole_unread(share)).collect()
}

/// Why a share can be smaller than it says: some rows of the source aren't in the whole.
pub fn whole_unread(share: &RecordedShare) -> Option<Message> {
    let rows = share.whole_unread?;
    Some(message!("view.case.impact.unread", n = rows, count = rows))
}

/// Whether a number can be too small.
pub(super) fn at_least(can_be_more: bool) -> MessageValue {
    MessageValue::keyword(if can_be_more { "yes" } else { "no" })
}

fn waiting(waiting: &DerivedWaiting) -> Vec<Message> {
    let waited = message!(
        "view.case.impact.waited",
        at = MessageValue::Timestamp(waiting.observed_at.clone()),
        least = at_least(waiting.at_least),
        n = waiting.requests,
        count = waiting.requests
    );
    let longest = waiting.longest_ms.map(|longest| message!("view.case.impact.longest", longest = duration(longest)));
    std::iter::once(waited).chain(longest).collect()
}

/// How far the cause is known.
pub fn status(status: Status) -> Message {
    match status {
        Status::Unestablished => message!("view.case.status.unestablished"),
        Status::ActorOnly => message!("view.case.status.actor_only"),
        Status::Ring => message!("view.case.status.ring"),
        Status::CandidatesOnly => message!("view.case.status.candidates_only"),
        Status::Narrowed => message!("view.case.status.narrowed"),
        Status::PartConfirmed => message!("view.case.status.part_confirmed"),
        Status::StatementConfirmed => message!("view.case.status.statement_confirmed"),
    }
}

/// The status of a case in which only its measured work confirms a statement. That makes it responsible for this work, and
/// not for what else went wrong on the server in the same time.
pub(super) fn did_the_work(somebody_waited: bool) -> Vec<Message> {
    let known = message!("view.case.status.work_confirmed");
    let limit = (!somebody_waited).then(|| message!("view.case.limit.only_its_work"));
    std::iter::once(known).chain(limit).collect()
}

/// Sessions are known to have had a part in it, and not more.
pub(super) fn contributed(sessions: usize, is_likely: bool) -> Message {
    if is_likely {
        message!("view.case.status.contributed_likely", n = sessions, count = sessions)
    } else {
        message!("view.case.status.contributed", n = sessions, count = sessions)
    }
}

/// Each of these sessions was at work on the object that the trouble is about, and one was enough for it.
pub(super) fn one_contributed(sessions: usize) -> Message {
    message!("view.case.status.one_contributed", count = sessions)
}

/// Those who waited for each other. Nobody is the head of a ring, so the sentence is about all of them.
pub(super) fn ring(members: &[&DerivedParticipant], when: &DerivedWhen, who: MessageValue) -> Message {
    let waited_with = |known: &Statement| match known {
        Statement::InRing { statement, relations } => {
            statement.is_known() && relations.iter().any(|ring| ring.when.is_same(when))
        }
        _ => false,
    };
    let (n, count) = (members.len(), members.len());
    if members.iter().all(|member| member.statements.iter().any(waited_with)) {
        message!("view.case.headline.ring", n = n, count = count, who = who)
    } else {
        message!("view.case.headline.ring_of_sessions", n = n, count = count, who = who)
    }
}

/// A server can report several deadlocks at once, and the sentence is only about the first one.
pub(super) fn with_other_rings(said: Message) -> Message {
    Message::append_paragraph(said, message!("view.case.headline.ring.others"))
}

/// What a list says of one of them, before the SQL if there is any.
pub fn member_of_ring(member: &ListedMember) -> Vec<Message> {
    let who = called(member.actor.as_ref());
    let waited = match (&member.sql, member.is_only_a_batch) {
        (Some(_), false) => message!("view.case.ring.statement", who = who),
        (Some(_), true) => message!("view.case.ring.batch", who = who),
        (None, _) => message!("view.case.ring.unread", who = who),
    };
    std::iter::once(waited).chain(member.was_ended.then(|| role_message(Role::Ended))).collect()
}

/// `None` if the list has all of them.
pub fn more_in_ring(more: u32) -> Option<Message> {
    (more > 0).then(|| message!("view.case.ring.more", n = more, count = more))
}

/// What a participant is called.
pub fn who(participant: &DerivedParticipant) -> Message {
    match (&participant.actor, &participant.client) {
        // The server's log has this one run, with who asked for it.
        (None, Some(_)) => message!("view.case.who.recorded_run"),
        (actor, _) => called(actor.as_ref()),
    }
}

fn called(actor: Option<&DerivedActor>) -> Message {
    let session = |id: &str| message!("view.case.who.session", id = MessageValue::name(id));
    match actor {
        Some(DerivedActor::Activity(key)) if key.is_a_query() => {
            message!("view.case.who.query", id = MessageValue::name(&key.session.id))
        }
        Some(DerivedActor::Activity(key)) => session(&key.session.id),
        Some(DerivedActor::Shared { key, .. }) => {
            message!("view.case.who.shared", id = MessageValue::name(&key.session.id))
        }
        Some(DerivedActor::WaitOwner(ActivityWaitOwner::Transaction { native_id, owner })) => {
            transaction_name(*owner, native_id)
        }
        Some(DerivedActor::WaitOwner(
            ActivityWaitOwner::Session { id, .. } | ActivityWaitOwner::Unknown { native_id: id, .. },
        )) => session(id),
        None => message!("view.case.who.measured"),
    }
}

/// When something was seen or measured.
pub(crate) fn when(when: &DerivedWhen) -> Message {
    let at = |at: &String| MessageValue::Timestamp(at.clone());
    match when {
        DerivedWhen::Look { at: moment } => message!("view.case.when.look", at = at(moment)),
        DerivedWhen::Measured { from, until } => {
            message!("view.case.when.measured", from = at(from), until = at(until))
        }
        DerivedWhen::Unknown => message!("view.case.when.unknown"),
    }
}

/// For which times the sentence before it is known.
fn seen_at<'w>(times: impl IntoIterator<Item = &'w DerivedWhen>) -> Message {
    let mut told: Vec<&DerivedWhen> = Vec::new();
    for when in times {
        if !told.contains(&when) {
            told.push(when);
        }
    }
    told.sort_by(|one, other| one.in_order(other));
    message!("view.case.when.seen", when = Message::list(told.into_iter().map(when).collect()))
}

/// What it did in the case, and why nothing more is known about it. If it did something else at another time, each part
/// has its time.
pub fn part_in_case(participant: &DerivedParticipant) -> Vec<Message> {
    let mut roles: Vec<Message> = Vec::new();
    for role in participant.all_roles() {
        let is_only_near = role == Role::Contributor && participant.was_only_at_affected_object();
        roles.push(if is_only_near { message!("view.case.role.at_affected_object") } else { role_message(role) });
        let times: Vec<_> = participant.roles.iter().filter(|at| at.roles.contains(&role)).map(|at| &at.when).collect();
        if times.len() < participant.roles.len() {
            roles.push(seen_at(times));
        }
    }
    roles.into_iter().chain(participant.unseen.as_ref().map(not_shown)).collect()
}

/// Why no reading shows a session or a transaction that others waited for.
pub(crate) fn not_shown(reason: &DerivedUnseen) -> Message {
    match reason {
        DerivedUnseen::NotVisible => message!("view.case.unseen.not_visible"),
        DerivedUnseen::NotListed => message!("view.case.unseen.not_listed"),
        DerivedUnseen::Withheld { user, application } => {
            // Whose session it is says whom to ask what it does.
            let known = |name: &Option<ClientName>| MessageValue::keyword(if name.is_some() { "yes" } else { "no" });
            let shown = |name: &Option<ClientName>| {
                MessageValue::name(&name.as_ref().map(ClientName::shown).unwrap_or_default())
            };
            message!(
                "view.case.unseen.withheld",
                has_application = known(application),
                application = shown(application),
                has_login = known(user),
                login = shown(user)
            )
        }
        DerivedUnseen::OnNode { node } => message!("view.case.unseen.on_node", node = MessageValue::name(node)),
        DerivedUnseen::NoSessionShowsIt => message!("view.case.unseen.no_session_shows_it"),
        DerivedUnseen::SessionNotKnown => message!("view.case.unseen.session_not_known"),
        DerivedUnseen::Prepared(PreparedTransaction::Named { name, commit, roll_back }) => message!(
            "view.case.unseen.prepared_as",
            name = MessageValue::name(name),
            commit = MessageValue::name(commit),
            roll_back = MessageValue::name(roll_back)
        ),
        DerivedUnseen::Prepared(PreparedTransaction::NotAsked) => message!("view.case.unseen.prepared"),
        DerivedUnseen::Prepared(PreparedTransaction::NotTold) => message!("view.case.unseen.prepared_not_told"),
        DerivedUnseen::Prepared(PreparedTransaction::OneOfSeveral) => {
            message!("view.case.unseen.prepared_one_of_several")
        }
        DerivedUnseen::Prepared(PreparedTransaction::Ended) => message!("view.case.unseen.prepared_ended"),
    }
}

fn role_message(role: Role) -> Message {
    match role {
        Role::Affected => message!("view.case.role.affected"),
        Role::Ended => message!("view.case.role.ended"),
        Role::IntermediateBlocker => message!("view.case.role.intermediate_blocker"),
        Role::HeadBlocker => message!("view.case.role.head_blocker"),
        Role::LastKnownBlocker => message!("view.case.role.last_known_blocker"),
        Role::Holder => message!("view.case.role.holder"),
        Role::Retainer => message!("view.case.role.retainer"),
        Role::Contributor => message!("view.case.role.contributor"),
        Role::Context => message!("view.case.role.context"),
    }
}

/// What it did at one moment.
pub fn sighting(seen: &DerivedSighting) -> Vec<Message> {
    let at = MessageValue::name(&seen.observed_at);
    let mut words = vec![match seen.state {
        Some(DerivedSessionState::Running) => message!("view.case.seen.running", at = at),
        Some(DerivedSessionState::Waiting) => message!("view.case.seen.waiting", at = at),
        Some(DerivedSessionState::Committing) => message!("view.case.seen.committing", at = at),
        Some(DerivedSessionState::TransactionRequest) => message!("view.case.seen.transaction_request", at = at),
        Some(DerivedSessionState::Idle) => message!("view.case.seen.idle", at = at),
        Some(DerivedSessionState::IdleInTransaction) => message!("view.case.seen.idle_in_transaction", at = at),
        None => message!("view.case.seen.unknown", at = at),
    }];
    if let Some(database) = &seen.database {
        words.push(message!("view.case.seen.database", database = MessageValue::name(database)));
    }
    if let Some(wait) = &seen.wait {
        let elapsed = wait.elapsed_ms.map(duration);
        words.extend(wait.wait_type.as_deref().map(MessageValue::state_word).map(|wait_type| match elapsed {
            Some(elapsed) => message!("view.case.seen.wait_for", wait_type = wait_type, elapsed = elapsed),
            None => message!("view.case.seen.wait", wait_type = wait_type),
        }));
        let resources = wait.resources.iter().map(|resource| MessageValue::name(&resource.native.id));
        words.extend(resources.map(|resource| message!("view.case.seen.resource", resource = resource)));
    }
    let held = seen.held.as_ref().and_then(DerivedHolding::measured);
    words.extend(held.map(|held| part_held(held, 1, false)));
    if matches!(seen.held, Some(DerivedHolding::Concluded(_))) {
        words.push(message!("view.case.held.likely"));
    }
    // The same amount needn't be said twice.
    let is_said = |bytes: &Counter| held.is_some_and(|held| held.unit == HeldUnit::Bytes && held.amount == *bytes);
    if let Some(reserved) = seen.reserved_memory_bytes.filter(|reserved| reserved.get() > 0 && !is_said(reserved)) {
        words.push(message!("view.case.seen.reserved_memory", size = MessageValue::Bytes(reserved.get() as f64)));
    }
    let log = seen.transaction.as_ref().and_then(|transaction| transaction.log_bytes);
    if let Some(log) = log.filter(|log| log.get() > 0) {
        words.push(message!("view.case.seen.transaction_log", size = MessageValue::Bytes(log.get() as f64)));
    }
    words.extend(seen.waiters.filter(|waiters| waiters.at_least > 0).map(waited_for));
    words
}

fn held(amount: Counter, unit: HeldUnit) -> MessageValue {
    let amount = amount.get();
    match unit {
        HeldUnit::Bytes => MessageValue::Bytes(amount as f64),
        HeldUnit::Workers => message!("view.case.held.workers", n = amount, count = amount).into(),
    }
}

/// All that there was of it, after an amount that already names the unit.
fn held_by_all(total: Counter, unit: HeldUnit) -> MessageValue {
    match unit {
        HeldUnit::Bytes => held(total, unit),
        HeldUnit::Workers => {
            let total = total.get();
            message!("view.case.held.workers_checked", n = total, count = total).into()
        }
    }
}

/// What one or several of them had of what ran short. It can be too little if there were more of them than anybody counted.
pub(super) fn part_held(part: &HeldAmount, holders: usize, can_be_more: bool) -> Message {
    let amount = held(part.amount, part.unit);
    match part.total.map(|total| held_by_all(total, part.unit)) {
        Some(total) if can_be_more => message!("view.case.held.at_least_part_of", amount = amount, total = total),
        Some(total) => message!("view.case.held.part_of", n = holders, amount = amount, total = total),
        None if can_be_more => message!("view.case.held.at_least_part", amount = amount),
        None => message!("view.case.held.part", n = holders, amount = amount),
    }
}

/// The many who had only little, in one line.
pub(super) fn small_holders(line: &DerivedSmallHolders) -> Message {
    let at = MessageValue::Timestamp(line.observed_at.clone());
    let (n, count) = (line.holders, line.holders);
    let most = held(line.most_each, line.together.unit);
    match line.together.ratio() {
        Some(ratio) => {
            let share = MessageValue::Percent(ratio);
            message!("view.case.held.small_ones_of", at = at, n = n, count = count, most = most, share = share)
        }
        None => {
            let together = held(line.together.amount, line.together.unit);
            message!("view.case.held.small_ones", at = at, n = n, count = count, most = most, together = together)
        }
    }
}

/// How many waited for it, as the server counts them.
fn waited_for(waiters: CountedWaiters) -> Message {
    let (n, count) = (waiters.at_least, waiters.at_least);
    match waiters.longest_ms {
        Some(longest) => {
            message!("view.case.seen.waited_for_longest", n = n, count = count, longest = duration(longest))
        }
        None => message!("view.case.seen.waited_for", n = n, count = count),
    }
}

/// What its SQL may be used for, why, and for which times that is known.
pub fn statement(known: &Statement, of: &DerivedParticipant) -> Vec<Message> {
    let relations: Vec<&DerivedRelation> = match known {
        Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. } => Vec::new(),
        Statement::InRing { relations, .. } | Statement::InLine { relations, .. } => relations.iter().collect(),
        Statement::Supported { support, .. } => support.iter().flat_map(|reason| &reason.relations).collect(),
        Statement::Disputed { statement, .. } | Statement::Responsible { statement } => {
            statement.relations().iter().collect()
        }
    };
    let when = (!relations.is_empty()).then(|| seen_at(relations.into_iter().map(|relation| &relation.when)));
    let read_at = known.statement().text_from.as_ref().map(|text| MessageValue::Timestamp(text.read_at.clone()));
    let read_at = read_at.map(|at| message!("view.case.statement.text_from", at = at));
    let inner = known.statement().inner_lock.as_ref().map(inner_lock);
    why(known, of).into_iter().chain(when).chain(inner).chain(read_at).collect()
}

/// How the statement could take a lock that its text doesn't show.
fn inner_lock(inner: &DerivedInnerLock) -> Message {
    match inner {
        DerivedInnerLock::Call => message!("view.case.statement.inner_call"),
        DerivedInnerLock::Unnamed { object } => {
            message!("view.case.statement.unnamed_object", object = MessageValue::name(object))
        }
    }
}

pub(super) fn why(known: &Statement, of: &DerivedParticipant) -> Vec<Message> {
    match known {
        Statement::Suffered { .. } => vec![message!("view.case.statement.suffered")],
        Statement::Current { .. } => vec![message!("view.case.statement.current")],
        Statement::Previous { .. } => vec![message!("view.case.statement.previous")],
        Statement::InRing { statement, .. } if statement.is_only_a_batch() => {
            vec![answered(AnsweredStatementKind::InRingBatch)]
        }
        Statement::InRing { .. } => vec![answered(AnsweredStatementKind::InRing)],
        Statement::InLine { .. } => vec![answered(AnsweredStatementKind::InLine)],
        Statement::Supported { support, .. } => std::iter::once(message!("view.case.statement.supported"))
            .chain(support.iter().map(|reason| support_message(&reason.why)))
            .collect(),
        Statement::Disputed { statement, against } => {
            let others = Message::list(against.iter().map(|other| named(of, other)).collect());
            vec![
                message!("view.case.statement.disputed", this = name_of(statement.statement()), others = others),
                proof_message(statement.proof()),
            ]
        }
        Statement::Responsible { statement } if *statement.proof() == DerivedStatementProof::MeasuredWork => {
            vec![message!("view.case.statement.did_the_work")]
        }
        Statement::Responsible { statement } => {
            vec![message!("view.case.statement.responsible"), proof_message(statement.proof())]
        }
    }
}

/// The same in a list, which shows one statement of each case. There, nobody may take a statement that waited for the one
/// that is responsible.
pub fn answered(kind: AnsweredStatementKind) -> Message {
    match kind {
        AnsweredStatementKind::Responsible => message!("view.case.statement.responsible"),
        AnsweredStatementKind::Supported => message!("view.case.statement.supported"),
        AnsweredStatementKind::SupportedBatch => message!("view.case.statement.supported_batch"),
        AnsweredStatementKind::Possible => message!("view.case.statement.possible"),
        AnsweredStatementKind::InRing => message!("view.case.statement.in_ring"),
        AnsweredStatementKind::InLine => message!("view.case.statement.in_line"),
        AnsweredStatementKind::InRingBatch => message!("view.case.statement.in_ring_batch"),
        AnsweredStatementKind::Suffered => message!("view.case.statement.suffered"),
        AnsweredStatementKind::Current => message!("view.case.statement.current"),
        AnsweredStatementKind::Previous => message!("view.case.statement.previous"),
    }
}

/// What a sentence calls one of its statements, if it has to tell it from another one.
pub(super) fn named(of: &DerivedParticipant, identity: &DerivedStatementIdentity) -> Message {
    let is_it = |known: &&Statement| known.statement().identity.as_ref() == Some(identity);
    let found = of.statements.iter().find(is_it).map(|known| name_of(known.statement()));
    found.unwrap_or_else(|| message!("view.case.statement.name.unknown"))
}

/// Its number in the query history if that is known, or else its hash, or the server's own name for it.
fn name_of(statement: &DerivedStatement) -> Message {
    let query = statement.history.as_ref().and_then(|found| match found {
        DerivedHistoryMatch::Exact { query, .. } => Some(query),
        _ => None,
    });
    let query = query.or(match &statement.identity {
        Some(DerivedStatementIdentity::QueryHistory(query) | DerivedStatementIdentity::StatementCounters(query)) => {
            Some(query)
        }
        _ => None,
    });
    match (query, &statement.query_hash, &statement.identity) {
        (Some(query), _, _) => message!("view.case.statement.name.query", id = MessageValue::name(&query.query_id)),
        (None, Some(hash), _) => message!("view.case.statement.name.hash", hash = MessageValue::name(hash)),
        // A name that covers the values of the SQL means nothing to a reader.
        (None, None, Some(DerivedStatementIdentity::Native(native))) if native.original.is_none() => {
            message!("view.case.statement.name.native", id = MessageValue::name(&native.id))
        }
        (None, None, _) => message!("view.case.statement.name.unknown"),
    }
}

fn support_message(support: &DerivedStatementSupport) -> Message {
    match support {
        DerivedStatementSupport::WritesBlockedObject => message!("view.case.support.writes_blocked_object"),
        DerivedStatementSupport::OwnTransaction => message!("view.case.support.own_transaction"),
        DerivedStatementSupport::InRequest => message!("view.case.support.in_request"),
        DerivedStatementSupport::InLastRequest { basis: DerivedLockBasis::ServerListed } => {
            message!("view.case.support.last_request_listed")
        }
        DerivedStatementSupport::InLastRequest { basis: DerivedLockBasis::ConcludedFromTransaction } => {
            message!("view.case.support.last_request_concluded")
        }
        DerivedStatementSupport::LastRequestChangesObject => {
            message!("view.case.support.last_request_changes_object")
        }
        DerivedStatementSupport::SeenOnObject { observed_at, .. } => {
            message!("view.case.support.seen_on_object", at = MessageValue::name(observed_at))
        }
        DerivedStatementSupport::HeldScarceResource => message!("view.case.support.held_scarce_resource"),
        DerivedStatementSupport::WritesLog => message!("view.case.support.writes_log"),
        DerivedStatementSupport::WritesLogAlone => message!("view.case.support.writes_log_alone"),
        DerivedStatementSupport::OwnPlan => message!("view.case.support.own_plan"),
        DerivedStatementSupport::MeasuredWork => message!("view.case.support.measured_work"),
        DerivedStatementSupport::ChangedMostRows { rows, of_all } => message!(
            "view.case.support.changed_most_rows",
            rows = MessageValue::Count(rows.get() as f64),
            all = MessageValue::Count(of_all.get() as f64)
        ),
        DerivedStatementSupport::FoundByCheck => message!("view.case.support.found_by_check"),
        DerivedStatementSupport::UsedStorage { used } => match used.work {
            StorageWork::PagesRead => message!(
                "view.case.support.read_from_storage",
                own = MessageValue::Count(used.own),
                listed = MessageValue::Count(used.listed)
            ),
            StorageWork::LogBytes => message!(
                "view.case.support.wrote_to_log",
                own = MessageValue::Bytes(used.own),
                listed = MessageValue::Bytes(used.listed)
            ),
        },
    }
}

/// Whether all that is known about it is how much it needed of something that others needed too.
pub(super) fn is_only_an_amount(known: &Statement) -> bool {
    let is_amount = |reason: &DerivedReason| matches!(reason.why, DerivedStatementSupport::UsedStorage { .. });
    matches!(known, Statement::Supported { support, .. } if support.iter().all(is_amount))
}

fn proof_message(proof: &DerivedStatementProof) -> Message {
    match proof {
        DerivedStatementProof::MeasuredWork => message!("view.case.proof.measured_work"),
        DerivedStatementProof::RunningTask => message!("view.case.proof.running_task"),
        DerivedStatementProof::StatementReservation => message!("view.case.proof.statement_reservation"),
        DerivedStatementProof::WholeTransaction => message!("view.case.proof.whole_transaction"),
        DerivedStatementProof::AskedForIt => message!("view.case.proof.asked_for_it"),
        DerivedStatementProof::StatementTransaction { basis: DerivedLockBasis::ServerListed } => {
            message!("view.case.proof.listed_lock")
        }
        DerivedStatementProof::StatementTransaction { basis: DerivedLockBasis::ConcludedFromTransaction } => {
            message!("view.case.proof.concluded_lock")
        }
    }
}

/// Which queries and plans of the query history it is, and how sure that is.
pub fn in_history(found: &DerivedHistoryMatch) -> Vec<Message> {
    let list = |queries: &[NativeQueryIdentity]| {
        MessageValue::names(&queries.iter().map(|query| &query.query_id).collect::<Vec<_>>())
    };
    match found {
        DerivedHistoryMatch::NoMatch { .. } => vec![message!("view.case.history.none")],
        DerivedHistoryMatch::Ambiguous { queries, omitted_queries, .. } => {
            let fit = message!("view.case.history.ambiguous", queries = list(queries));
            std::iter::once(fit).chain(more_queries(*omitted_queries)).collect()
        }
        DerivedHistoryMatch::Family { queries, omitted_queries, .. } => {
            let same = message!("view.case.history.family", queries = list(queries));
            std::iter::once(same).chain(more_queries(*omitted_queries)).collect()
        }
        DerivedHistoryMatch::Recorded { family, .. } => recorded_as(family),
        DerivedHistoryMatch::Exact { query, plans, .. } => {
            let plans = plans.iter().map(|plan| {
                let id = MessageValue::name(&plan.identity.plan_id);
                match plan.link {
                    DerivedPlanLink::Running => message!("view.case.history.plan_running", plan = id),
                    DerivedPlanLink::Historical => message!("view.case.history.plan_historical", plan = id),
                }
            });
            let query = message!("view.case.history.query", query = MessageValue::name(&query.query_id));
            std::iter::once(query).chain(plans).collect()
        }
    }
}

fn more_queries(omitted: u32) -> Option<Message> {
    (omitted > 0).then(|| message!("view.case.history.more", n = omitted, count = omitted))
}

/// Says that a query is in a procedure whose name the login may not see, and how to see it. It names one of them, because
/// the same right shows the others.
pub(crate) fn unnamed_object(family: &StatementFamily) -> Option<Message> {
    let (query, lookup) =
        family.members.iter().find_map(|member| Some((&member.query, member.object_lookup.as_ref()?)))?;
    let unnamed = message!("check.work_share.caveat.unnamed_object", id = MessageValue::name(&query.query_id));
    Some(Message::paragraph(vec![unnamed, how_to_find_the_name(lookup)]))
}

/// Each of its queries, the procedures that have it and the plans that it had.
fn recorded_as(family: &StatementFamily) -> Vec<Message> {
    let named: Vec<_> = family.members.iter().map(|member| member.query.query_id.clone()).collect();
    let queries = family.members.len() + family.omitted.as_ref().map_or(0, |rest| rest.members as usize);
    let all =
        message!("view.case.history.recorded", n = queries, count = queries, queries = MessageValue::names(&named));
    let objects: BTreeSet<_> = family.members.iter().filter_map(|member| member.object.clone()).collect();
    let objects = (!objects.is_empty())
        .then(|| message!("view.case.history.objects", objects = MessageValue::names(&Vec::from_iter(objects))));
    let plans: Vec<_> =
        family.members.iter().flat_map(|member| &member.plans).map(|plan| plan.plan_id.clone()).collect();
    let plans = (!plans.is_empty()).then(|| message!("view.case.history.plans", plans = MessageValue::names(&plans)));
    [Some(all), objects, unnamed_object(family), plans].into_iter().flatten().collect()
}

/// The few statements that come into question, and for which times that is known.
pub fn narrowing(few: &DerivedNarrowing) -> Vec<Message> {
    vec![narrowed(few), seen_at(few.relations.iter().map(|relation| &relation.when))]
}

/// The few statements that come into question, if not one of them is known to be it.
pub(super) fn narrowed(narrowing: &DerivedNarrowing) -> Message {
    message!(
        "view.case.narrowed",
        object = MessageValue::name(&narrowing.object),
        n = narrowing.checked,
        count = narrowing.checked
    )
}

/// Why none of its statements could be proven. With several looks at it, also for which of them.
pub fn gaps(participant: &DerivedParticipant) -> Vec<Vec<Message>> {
    let several = participant.roles.len() > 1;
    let gaps = participant.unproven.iter();
    gaps.map(|gap| std::iter::once(unproven(&gap.reason)).chain(several.then(|| seen_at(&gap.when))).collect())
        .collect()
}

pub(super) fn unproven(reason: &DerivedUnproven) -> Message {
    match reason {
        DerivedUnproven::StatementChanged => message!("view.case.unproven.statement_changed"),
        DerivedUnproven::Ended => message!("view.case.unproven.ended"),
        DerivedUnproven::WaitEnded => message!("view.case.unproven.wait_ended"),
        DerivedUnproven::EarlierStatements => message!("view.case.unproven.earlier_statements"),
        DerivedUnproven::NotOfTheStatement => message!("view.case.unproven.not_of_the_statement"),
        DerivedUnproven::AnotherHolderPossible => message!("view.case.unproven.another_holder_possible"),
        DerivedUnproven::NoCurrentStatement => message!("view.case.unproven.no_current_statement"),
        DerivedUnproven::Indistinguishable => message!("view.case.unproven.indistinguishable"),
        DerivedUnproven::Refused { refusal } => message!("view.case.unproven.refused", reason = refusal.message()),
        DerivedUnproven::QueuedBehindAnother => message!("view.case.unproven.queued_behind_another"),
        DerivedUnproven::StartNotShown => message!("view.case.unproven.start_not_shown"),
        DerivedUnproven::InsideAnotherStatement => message!("view.case.unproven.inside_another_statement"),
        DerivedUnproven::AnswerIncomplete => message!("view.case.unproven.answer_incomplete"),
        DerivedUnproven::NotAsked => message!("view.case.unproven.not_asked"),
        DerivedUnproven::UntestedLock { native_kind } => {
            message!("view.case.unproven.untested_lock", kind = MessageValue::state_word(native_kind))
        }
        DerivedUnproven::UntestedSituation { native_kind } => {
            message!("view.case.unproven.untested_situation", kind = MessageValue::state_word(native_kind))
        }
        DerivedUnproven::ReadStopped { stop } => message!("view.case.unproven.read_stopped", reason = stop.message()),
    }
}

/// Why it is said that others waited for the blocker, if the server didn't say so itself.
pub(super) fn concluded(basis: DerivedWaitBasis, blocker: Message) -> Option<Message> {
    match basis {
        DerivedWaitBasis::EngineReported | DerivedWaitBasis::LockPair | DerivedWaitBasis::DeadlockReport => None,
        DerivedWaitBasis::Concluded => Some(message!("view.case.wait.concluded", blocker = blocker)),
        DerivedWaitBasis::OnlyCandidate => Some(message!("view.case.wait.only_candidate", blocker = blocker)),
    }
}

/// Who waited for whom, and for what.
pub fn wait(edge: &DerivedWaitEdge, case: &DerivedParticipants) -> Vec<Message> {
    // The case is valid only if both ends of a wait are in it.
    let name = |id: &str| case.get(id).map_or_else(|| Message::from(id), who);
    let waiter = name(&edge.waiter);
    let blocker = match &edge.blocker {
        DerivedWaitBlocker::Participant { id } => Some(name(id)),
        DerivedWaitBlocker::Unknown { .. } => None,
    };
    let named = blocker.clone();
    let elapsed = edge.elapsed_ms.map(duration);
    let mut words = vec![match (blocker, elapsed) {
        (Some(blocker), Some(elapsed)) => {
            message!("view.case.wait.named_for", waiter = waiter, blocker = blocker, elapsed = elapsed)
        }
        (Some(blocker), None) => message!("view.case.wait.named", waiter = waiter, blocker = blocker),
        (None, Some(elapsed)) => message!("view.case.wait.unknown_for", waiter = waiter, elapsed = elapsed),
        (None, None) => message!("view.case.wait.unknown", waiter = waiter),
    }];
    words.extend(named.and_then(|blocker| concluded(edge.basis, blocker)));
    if let Some(wait_type) = &edge.wait_type {
        words.push(message!("view.case.wait.type", wait_type = MessageValue::state_word(wait_type)));
    }
    if let Some(object) = &edge.object {
        let object = object_of(edge.object_kind, object);
        words.push(match &edge.index {
            Some(index) => message!("view.case.wait.index", object = object, index = MessageValue::name(index)),
            None => message!("view.case.wait.object", object = object),
        });
    }
    let mode = |mode: &Option<String>| mode.as_deref().map(MessageValue::state_word);
    match (mode(&edge.mode), mode(&edge.held_mode)) {
        (Some(mode), Some(held)) => words.push(message!("view.case.wait.modes", mode = mode, held = held)),
        (Some(mode), None) => words.push(message!("view.case.wait.mode", mode = mode)),
        (None, Some(held)) => words.push(message!("view.case.wait.held", held = held)),
        (None, None) => {}
    }
    words.extend(being_changed(edge.being_changed));
    words
}

/// Its name, and what it is if the server said so.
fn object_of(kind: Option<DerivedObjectKind>, name: &str) -> Message {
    let kind = MessageValue::keyword(match kind {
        Some(DerivedObjectKind::Table) => "table",
        Some(DerivedObjectKind::View) => "view",
        Some(DerivedObjectKind::Procedure) => "procedure",
        Some(DerivedObjectKind::Function) => "function",
        Some(DerivedObjectKind::Trigger) => "trigger",
        Some(DerivedObjectKind::Other) | None => "other",
    });
    message!("view.case.wait.object_of", kind = kind, name = MessageValue::name(name))
}

/// Only what the locks show. If nobody could list them, nothing is said, because it can be true all the same.
fn being_changed(changed: Option<bool>) -> Option<Message> {
    (changed == Some(true)).then(|| message!("view.case.wait.being_changed"))
}

/// Why nobody can say who has the lock for which a whole queue waits. `None` if the reason is only about one wait.
pub(super) fn unnamed_holder(reason: UnknownWaitOwner) -> Option<Message> {
    let not_asked = || message!("view.case.who.long_queue");
    match reason {
        UnknownWaitOwner::LongQueue => Some(not_asked()),
        UnknownWaitOwner::LongQueueAndNoRight => {
            Some(Message::paragraph(vec![not_asked(), message!("view.case.who.long_queue_no_right")]))
        }
        UnknownWaitOwner::NotListed => Some(message!("view.case.who.not_listed")),
        UnknownWaitOwner::LatchTransition | UnknownWaitOwner::UntrackedLatch | UnknownWaitOwner::Other => None,
    }
}

/// How many waited for one thing at one moment.
pub fn shared_wait(wait: &DerivedSharedWait) -> Message {
    let waiters = waiters(wait);
    let at = MessageValue::name(&wait.observed_at);
    let types = || wait.by_type.iter().map(|kind| kind.wait_type.clone());
    let resource = match &wait.waited_for {
        Contended::Resource(resource) => MessageValue::name(&resource.native.id),
        Contended::Shortage(_) => MessageValue::list(&types().collect::<Vec<_>>()),
        Contended::Unnamed(_) => {
            return message!("view.case.shared_wait.unnamed", n = waiters, count = waiters, at = at);
        }
        Contended::Client(ClientWait { client: KnownClient::Program { login, application }, .. }) => {
            return message!(
                "view.case.shared_wait.client",
                n = waiters,
                count = waiters,
                application = MessageValue::name(application),
                login = MessageValue::name(login),
                at = at
            );
        }
        Contended::Client(ClientWait { client: KnownClient::Statement { .. }, .. }) => {
            return message!("view.case.shared_wait.unnamed_client", n = waiters, count = waiters, at = at);
        }
    };
    let waited = match &wait.object {
        Some(object) => {
            let object = object_of(wait.object_kind, object);
            message!(
                "view.case.shared_wait.object",
                n = waiters,
                count = waiters,
                resource = resource,
                object = object,
                at = at
            )
        }
        None => message!("view.case.shared_wait.resource", n = waiters, count = waiters, resource = resource, at = at),
    };
    match being_changed(wait.being_changed) {
        Some(changed) => Message::paragraph(vec![waited, changed]),
        None => waited,
    }
}

/// What is responsible without being a statement or a session, and how that is known.
pub fn responsible_part(part: &ResponsiblePart, case: &DerivedParticipants) -> Vec<Message> {
    let name = MessageValue::name(part.name());
    let mut words = vec![match part.kind() {
        kind if part.is_only_likely() => {
            let kind = match kind {
                DerivedPartKind::Login => "login",
                DerivedPartKind::Application => "application",
                DerivedPartKind::Setting => "setting",
                _ => "other",
            };
            message!("view.case.part.likely", kind = MessageValue::keyword(kind), name = name)
        }
        DerivedPartKind::Job => message!("view.case.part.job", name = name),
        DerivedPartKind::Setting => message!("view.case.part.setting", name = name),
        DerivedPartKind::SchemaChange => message!("view.case.part.schema_change", name = name),
        DerivedPartKind::Maintenance => message!("view.case.part.maintenance", name = name),
        DerivedPartKind::ServiceLimit => message!("view.case.part.service_limit", name = name),
        DerivedPartKind::Application => message!("view.case.part.application", name = name),
        DerivedPartKind::Login => message!("view.case.part.login", name = name),
        DerivedPartKind::Member => message!("view.case.part.member", name = name),
    }];
    words.extend(part.value().map(|value| message!("view.case.part.value", value = MessageValue::name(value))));
    words.extend(part.used().map(|used| message!("view.case.part.used", used = MessageValue::name(used))));
    words.extend(part.object().map(|object| message!("view.case.part.object", object = MessageValue::name(object))));
    words.push(match part.proof() {
        // The first sentence says it.
        DerivedPartProof::Likely => return words,
        DerivedPartProof::EngineReported => message!("view.case.part.engine_reported"),
        DerivedPartProof::ReachedLimit => message!("view.case.part.reached_limit"),
        DerivedPartProof::FoundByCheck => message!("view.case.part.found_by_check"),
        DerivedPartProof::Listed { at } => {
            message!("view.case.part.listed", at = MessageValue::Timestamp(at.clone()))
        }
        DerivedPartProof::RanAsParticipant { participant, .. } => {
            let worker = case.get(participant).map_or_else(|| Message::from(participant.as_str()), who);
            message!("view.case.part.ran_as", who = worker)
        }
    });
    words
}

#[cfg(test)]
mod tests;
