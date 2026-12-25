//! What a case says about one participant, one statement or one wait, sentence by sentence. The command line and the tools
//! print these. The app has the same messages.
use crate::{blocking::transaction_name, work_share::kind};
use culprit_model::{
    Counter, LocalizedText, NativeQueryIdentity, Unit,
    derived_diagnosis::{
        DerivedAttributionStatus as Status, DerivedClaimKind, DerivedLockBasis, DerivedPartKind,
        DerivedParticipantRole as Role, DerivedPlanLink, DerivedSessionState, DerivedUnseen,
    },
    finding::Confidence,
    i18n::{Message, MessageValue},
    message,
    workload::{
        family::{StatementFamily, WorkExtent},
        share::RecordedShare,
    },
};
use culprit_protocol::{
    ActivityWaitOwner,
    derived_diagnosis::{
        DerivedClaim, DerivedConfidence, DerivedImpact, DerivedWaiting,
        participants::{
            DerivedActor, DerivedHistoryMatch, DerivedNarrowing, DerivedPartProof, DerivedParticipant,
            DerivedParticipantStatement as Statement, DerivedParticipants, DerivedSharedWait, DerivedSighting,
            DerivedStatementProof, DerivedStatementSupport, DerivedUnproven, DerivedWaitBlocker, DerivedWaitEdge,
            ResponsiblePart,
        },
    },
};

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

/// How many waited at once and for how long, and of which recorded work it did most. Nothing if neither is known.
pub fn impact(impact: &DerivedImpact) -> Vec<Message> {
    let waited = impact.waiting.iter().flat_map(waiting);
    let any = |holds: fn(&RecordedShare) -> bool| impact.shares.iter().any(holds);
    let lost = any(|share| [share.own_extent, share.whole_extent].contains(&WorkExtent::AtLeast));
    let limits = [
        lost.then(|| message!("view.case.impact.lost")),
        any(|share| share.also_in_callers).then(|| message!("view.case.impact.in_callers")),
    ];
    waited.chain(impact.shares.iter().flat_map(recorded_share)).chain(limits.into_iter().flatten()).collect()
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
    let count = |periods: u32| MessageValue::Count(f64::from(periods));
    let read = (share.periods < share.expected_periods).then(|| {
        message!("view.case.impact.periods", read = count(share.periods), all = count(share.expected_periods))
    });
    std::iter::once(had).chain(calls).chain(read).collect()
}

fn waiting(waiting: &DerivedWaiting) -> Vec<Message> {
    let waited = message!(
        "view.case.impact.waited",
        at = MessageValue::Timestamp(waiting.observed_at.clone()),
        least = MessageValue::keyword(if waiting.at_least { "yes" } else { "no" }),
        n = waiting.requests,
        count = MessageValue::Count(f64::from(waiting.requests))
    );
    let longest = waiting.longest_ms.map(|longest| message!("view.case.impact.longest", longest = duration(longest)));
    std::iter::once(waited).chain(longest).collect()
}

/// How far the cause is known.
pub fn status(status: Status) -> Message {
    match status {
        Status::Unestablished => message!("view.case.status.unestablished"),
        Status::ActorOnly => message!("view.case.status.actor_only"),
        Status::CandidatesOnly => message!("view.case.status.candidates_only"),
        Status::Narrowed => message!("view.case.status.narrowed"),
        Status::PartConfirmed => message!("view.case.status.part_confirmed"),
        Status::StatementConfirmed => message!("view.case.status.statement_confirmed"),
    }
}

/// What a participant is called.
pub fn who(participant: &DerivedParticipant) -> Message {
    let session = |id: &str| message!("view.case.who.session", id = MessageValue::name(id));
    match &participant.actor {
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

/// What it did in the case, and why nothing more is known about it.
pub fn part_in_case(participant: &DerivedParticipant) -> Vec<Message> {
    let unseen = participant.unseen.map(|reason| match reason {
        DerivedUnseen::NotVisible => message!("view.case.unseen.not_visible"),
        DerivedUnseen::NotListed => message!("view.case.unseen.not_listed"),
    });
    participant.roles.iter().map(|role| role_message(*role)).chain(unseen).collect()
}

fn role_message(role: Role) -> Message {
    match role {
        Role::Affected => message!("view.case.role.affected"),
        Role::IntermediateBlocker => message!("view.case.role.intermediate_blocker"),
        Role::HeadBlocker => message!("view.case.role.head_blocker"),
        Role::LastKnownBlocker => message!("view.case.role.last_known_blocker"),
        Role::Holder => message!("view.case.role.holder"),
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
    words
}

/// What its SQL may be used for, and why.
pub fn statement(known: &Statement) -> Vec<Message> {
    match known {
        Statement::Suffered { .. } => vec![message!("view.case.statement.suffered")],
        Statement::Current { .. } => vec![message!("view.case.statement.current")],
        Statement::Previous { .. } => vec![message!("view.case.statement.previous")],
        Statement::Supported { support, .. } => std::iter::once(message!("view.case.statement.supported"))
            .chain(support.iter().map(support_message))
            .collect(),
        Statement::Responsible { statement } => {
            vec![message!("view.case.statement.responsible"), proof_message(statement.proof())]
        }
    }
}

fn support_message(support: &DerivedStatementSupport) -> Message {
    match support {
        DerivedStatementSupport::WritesBlockedObject => message!("view.case.support.writes_blocked_object"),
        DerivedStatementSupport::OwnTransaction => message!("view.case.support.own_transaction"),
        DerivedStatementSupport::InLastRequest { basis: DerivedLockBasis::ServerListed } => {
            message!("view.case.support.last_request_listed")
        }
        DerivedStatementSupport::InLastRequest { basis: DerivedLockBasis::ConcludedFromTransaction } => {
            message!("view.case.support.last_request_concluded")
        }
        DerivedStatementSupport::SeenOnObject { observed_at, .. } => {
            message!("view.case.support.seen_on_object", at = MessageValue::name(observed_at))
        }
        DerivedStatementSupport::WaitedInRing => message!("view.case.support.waited_in_ring"),
        DerivedStatementSupport::HeldScarceResource => message!("view.case.support.held_scarce_resource"),
        DerivedStatementSupport::OwnPlan => message!("view.case.support.own_plan"),
        DerivedStatementSupport::MeasuredWork => message!("view.case.support.measured_work"),
        DerivedStatementSupport::FoundByCheck => message!("view.case.support.found_by_check"),
    }
}

fn proof_message(proof: &DerivedStatementProof) -> Message {
    match proof {
        DerivedStatementProof::MeasuredWork => message!("view.case.proof.measured_work"),
        DerivedStatementProof::QueuedRequest => message!("view.case.proof.queued_request"),
        DerivedStatementProof::RunningTask => message!("view.case.proof.running_task"),
        DerivedStatementProof::StatementReservation => message!("view.case.proof.statement_reservation"),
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
        MessageValue::list(&queries.iter().map(|query| query.query_id.clone()).collect::<Vec<_>>())
    };
    match found {
        DerivedHistoryMatch::NoMatch { .. } => vec![message!("view.case.history.none")],
        DerivedHistoryMatch::Ambiguous { queries, .. } => {
            vec![message!("view.case.history.ambiguous", queries = list(queries))]
        }
        DerivedHistoryMatch::Family { queries, .. } => {
            vec![message!("view.case.history.family", queries = list(queries))]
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

/// Each of its queries with the plans that it had.
fn recorded_as(family: &StatementFamily) -> Vec<Message> {
    let named: Vec<_> = family.members.iter().map(|member| member.query.query_id.clone()).collect();
    let queries = family.members.len() + family.omitted.as_ref().map_or(0, |rest| rest.members as usize);
    let all = message!(
        "view.case.history.recorded",
        n = queries,
        count = MessageValue::Count(queries as f64),
        queries = MessageValue::list(&named)
    );
    let plans: Vec<_> =
        family.members.iter().flat_map(|member| &member.plans).map(|plan| plan.plan_id.clone()).collect();
    let plans = (!plans.is_empty()).then(|| message!("view.case.history.plans", plans = MessageValue::list(&plans)));
    std::iter::once(all).chain(plans).collect()
}

/// The few statements that come into question, if not one of them is known to be it.
pub fn narrowed(narrowing: &DerivedNarrowing) -> Message {
    message!(
        "view.case.narrowed",
        object = MessageValue::name(&narrowing.object),
        n = narrowing.checked,
        count = MessageValue::Count(f64::from(narrowing.checked))
    )
}

/// Why none of its statements could be proven.
pub fn unproven(reason: &DerivedUnproven) -> Message {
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

/// Who waited for whom, and for what.
pub fn wait(edge: &DerivedWaitEdge, case: &DerivedParticipants) -> Vec<Message> {
    // The case is valid only if both ends of a wait are in it.
    let name = |id: &str| case.get(id).map_or_else(|| Message::from(id), who);
    let waiter = name(&edge.waiter);
    let blocker = match &edge.blocker {
        DerivedWaitBlocker::Participant { id } => Some(name(id)),
        DerivedWaitBlocker::Unknown { .. } => None,
    };
    let elapsed = edge.elapsed_ms.map(duration);
    let mut words = vec![match (blocker, elapsed) {
        (Some(blocker), Some(elapsed)) => {
            message!("view.case.wait.named_for", waiter = waiter, blocker = blocker, elapsed = elapsed)
        }
        (Some(blocker), None) => message!("view.case.wait.named", waiter = waiter, blocker = blocker),
        (None, Some(elapsed)) => message!("view.case.wait.unknown_for", waiter = waiter, elapsed = elapsed),
        (None, None) => message!("view.case.wait.unknown", waiter = waiter),
    }];
    if let Some(wait_type) = &edge.wait_type {
        words.push(message!("view.case.wait.type", wait_type = MessageValue::state_word(wait_type)));
    }
    if let Some(object) = edge.object.as_deref().map(MessageValue::name) {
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
    words
}

/// How many waited for one thing at one moment.
pub fn shared_wait(wait: &DerivedSharedWait) -> Message {
    let waiters = wait.by_type.iter().map(|kind| kind.waiters).fold(0, u32::saturating_add);
    let (count, at) = (MessageValue::Count(f64::from(waiters)), MessageValue::name(&wait.observed_at));
    let resource = MessageValue::name(&wait.resource.native.id);
    match &wait.object {
        Some(object) => {
            let object = MessageValue::name(object);
            message!(
                "view.case.shared_wait.object",
                n = waiters,
                count = count,
                resource = resource,
                object = object,
                at = at
            )
        }
        None => message!("view.case.shared_wait.resource", n = waiters, count = count, resource = resource, at = at),
    }
}

/// What is responsible without being a statement or a session, and how that is known.
pub fn responsible_part(part: &ResponsiblePart, case: &DerivedParticipants) -> Vec<Message> {
    let name = MessageValue::name(part.name());
    let mut words = vec![match part.kind() {
        DerivedPartKind::Job => message!("view.case.part.job", name = name),
        DerivedPartKind::Setting => message!("view.case.part.setting", name = name),
        DerivedPartKind::SchemaChange => message!("view.case.part.schema_change", name = name),
        DerivedPartKind::Maintenance => message!("view.case.part.maintenance", name = name),
        DerivedPartKind::ServiceLimit => message!("view.case.part.service_limit", name = name),
    }];
    words.extend(part.value().map(|value| message!("view.case.part.value", value = MessageValue::name(value))));
    words.extend(part.object().map(|object| message!("view.case.part.object", object = MessageValue::name(object))));
    words.push(match part.proof() {
        DerivedPartProof::EngineReported => message!("view.case.part.engine_reported"),
        DerivedPartProof::ReachedLimit => message!("view.case.part.reached_limit"),
        DerivedPartProof::FoundByCheck => message!("view.case.part.found_by_check"),
        DerivedPartProof::RanAsParticipant { participant } => {
            let worker = case.get(participant).map_or_else(|| Message::from(participant.as_str()), who);
            message!("view.case.part.ran_as", who = worker)
        }
    });
    words
}

#[cfg(test)]
mod tests;
