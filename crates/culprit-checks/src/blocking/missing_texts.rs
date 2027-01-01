//! What an incident says about the SQL and the names of a chain that nobody has read. The poll records who waits for
//! whom, and the texts come with a read of their own, so a server that has no room for that one costs only the texts.
use super::{
    taking_part::{SeenAt, awaited_memory},
    wording::how_to_find_the_name,
};
use crate::views::incident_history::issue_message;
use culprit_model::{
    ActivityKey,
    coverage::StateSourceCoverage,
    derived_diagnosis::DerivedParticipantRole as Role,
    i18n::{Message, MessageValue, ReportText},
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    DiagnosticAnalysisStatus,
    activity::{
        ActivityLock, ActivitySession, ActivityWaitClass, AnswerPart, ChainReads, MissingPart, MissingReason,
        NativeSessionDetails, RequestCode, RequestPoint,
    },
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::participants::{
        DerivedParticipants, DerivedSighting, DerivedStatement, DerivedTransaction, DerivedWaitBlocker,
    },
};

/// Everything that an incident about a chain doesn't know, with the reason.
pub fn about_gaps<Row>(
    taken: &DerivedParticipants,
    analysis: DiagnosticAnalysisStatus,
    issue: Option<&DiagnosticAnalysisIssue>,
    reads: ChainReads<'_, Row>,
) -> Vec<Message> {
    let missing = reads.missing();
    // Its own sentence says why the question about them brought nothing.
    let asked = missing.iter().any(|one| one.part == AnswerPart::Statements);
    let texts = (!asked).then(|| about_missing_texts(taken, analysis, issue)).flatten();
    texts
        .into_iter()
        .chain(about_left_out(reads.left_out()))
        .chain(missing.into_iter().map(about_missing_part))
        .chain(about_unnamed_object(reads))
        .collect()
}

/// What this poll of the case doesn't know about its sessions, with the reason.
pub fn about_poll(taken: &DerivedParticipants, poll: &StateSourceCoverage) -> Vec<Message> {
    let blockers = lacks_a_blocker(taken).then(|| poll.unread_blockers_message()).flatten();
    blockers.into_iter().chain(about_transactions(taken, poll)).collect()
}

/// Whether somebody in the case waits, or can wait, and nobody knows for whom. Then it matters what the poll didn't read
/// about blockers. What it lacks can be about the sessions of another case.
fn lacks_a_blocker(taken: &DerivedParticipants) -> bool {
    let is_told = |waiter: &str| {
        let mut edges = taken.edges.iter().filter(|edge| edge.waiter == waiter);
        edges.any(|edge| matches!(edge.blocker, DerivedWaitBlocker::Participant { .. }))
    };
    let can_wait = |seen: &DerivedSighting| match seen.waited {
        Some(waited) => waited,
        None => seen.wait.is_some() || seen.waiters.is_some(),
    };
    taken
        .entries
        .iter()
        .any(|one| one.is(Role::LastKnownBlocker) || one.sightings.iter().any(can_wait) && !is_told(one.id()))
}

/// `None` if the poll shows the transactions of its sessions, or if nobody in the case has one open.
fn about_transactions(taken: &DerivedParticipants, poll: &StateSourceCoverage) -> Option<Message> {
    let mut seen = taken.entries.iter().flat_map(|one| &one.sightings);
    let has_one = |open: &DerivedTransaction| open.open_count.is_some_and(|count| count > 0);
    let is_open = seen.any(|seen| seen.transaction.as_ref().is_some_and(has_one));
    is_open.then(|| poll.unread_transactions_message()).flatten()
}

/// What an incident about a request that waited for memory can't say about those who had it. `None` if the poll shows all
/// of them, or if the request waited for something else.
pub fn about_query_memory<N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    key: &ActivityKey,
) -> Option<Message> {
    let row = seen.index.by_key().get(key)?;
    if row.request_wait()?.class != Some(ActivityWaitClass::ExecutionGrant) {
        return None;
    }
    let queue = awaited_memory(seen, key);
    let said = seen.query_memory.and_then(|gap| gap.message(queue.as_ref()));
    // An engine that never says who has memory has nothing to explain.
    let is_told = said.is_some() || queue.is_some() || row.session_context.query_memory().is_none();
    said.or_else(|| (!is_told).then(|| message!("view.blocking.memory.queue_unknown")))
}

/// A live view keeps its sessions and says which part of the answer about them didn't come.
pub fn with_missing_parts(mut notes: Vec<ReportText>, missing: &[MissingPart]) -> Vec<ReportText> {
    notes.extend(missing.iter().map(|one| about_missing_part(one).into()));
    notes
}

/// `None` if every text was asked for. Each one that didn't come then has its own reason.
fn about_missing_texts(
    taken: &DerivedParticipants,
    analysis: DiagnosticAnalysisStatus,
    issue: Option<&DiagnosticAnalysisIssue>,
) -> Option<Message> {
    let mut statements = taken.entries.iter().flat_map(|one| &one.statements);
    if !statements.any(|statement| nobody_asked(statement.statement())) {
        return None;
    }
    match issue {
        None | Some(DiagnosticAnalysisIssue::Queued) if analysis.needs_work() => {
            Some(message!("view.blocking.texts.coming"))
        }
        issue => Some(message!("view.blocking.texts.unread", reason = issue_message(issue?))),
    }
}

/// One question has a limit, and an incident says so if it cost something.
fn about_left_out(count: u32) -> Option<Message> {
    (count > 0).then(|| message!("view.blocking.texts.left_out", count = count))
}

/// What didn't come, and why.
pub fn about_missing_part(MissingPart { part, reason }: &MissingPart) -> Message {
    let part = MessageValue::keyword(match part {
        AnswerPart::Locks => "locks",
        AnswerPart::Statements => "statements",
        AnswerPart::LockTaker => "taker",
        AnswerPart::ObjectName => "object",
        AnswerPart::Progress => "progress",
        AnswerPart::TransactionName => "transaction",
        AnswerPart::Transactions => "times",
    });
    match reason {
        MissingReason::NotInTime => message!("view.blocking.missing.late", part = part),
        MissingReason::LimitReached => message!("view.blocking.missing.limit", part = part),
        reason if reason.lacks_a_right() => message!("view.blocking.missing.denied", part = part),
        MissingReason::Refused { .. } => message!("view.blocking.missing.refused", part = part),
        MissingReason::UnclearLock => message!("view.blocking.missing.unclear"),
        MissingReason::UnlistedHolder => message!("view.blocking.missing.unlisted"),
        MissingReason::CutList { listed, waiting } => {
            let [listed, waiting] = [listed, waiting].map(|count| MessageValue::Count(f64::from(*count)));
            message!("view.blocking.missing.cut", part = part, listed = listed, waiting = waiting)
        }
        MissingReason::LongQueue { waiting } => {
            message!("view.blocking.missing.queue", part = part, waiting = MessageValue::Count(f64::from(*waiting)))
        }
    }
}

/// `None` if everything that somebody waited for has its name, or if nobody can look it up.
fn about_unnamed_object<Row>(reads: ChainReads<'_, Row>) -> Option<Message> {
    let (session, lookup) = reads.unnamed_object()?;
    let unnamed = message!("view.blocking.texts.unnamed", session = MessageValue::name(&session.id));
    Some(Message::paragraph(vec![unnamed, how_to_find_the_name(lookup)]))
}

/// A request that is known only by its batch has the text there. Its statement never gets one.
fn nobody_asked(statement: &DerivedStatement) -> bool {
    let batch = statement.code.as_ref().and_then(RequestCode::batch);
    let text = batch.unwrap_or(&statement.sql);
    matches!(text, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected })
}

#[cfg(test)]
mod tests;
