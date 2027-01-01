//! The answer about each thing that there isn't enough of, on the screen. Those who wait for it are in no chain, because the
//! server names nobody whom they wait for. An incident about the same wait finds out by the same rules who had it.
use super::{Case, JudgedCase};
use crate::blocking::{SeenAt, about_poll, about_query_memory, blocking_status, taking_part, waited_ms};
use culprit_check_kit::own_signals::{OwnSignal, OwnWords, SeenInPoll, Unexplained, measured};
use culprit_model::{
    EngineId, Result, StateSourceCoverage,
    derived_diagnosis::DerivedAttributionStatus,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosticLifecycle, Look, NativeRecordIdentity,
    activity::{ActivityLock, ActivityWaitClass, NativeSessionDetails, RequestPoint},
    blocking::{BlockingClassifier, Contended, LiveShortage},
    derived_diagnosis::DerivedCase,
    recipes::{Asks, Trigger},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
};

/// The sessions of one look as an activity poll sees them.
pub struct SeenSessions<'f, 'a, Row> {
    pub engine: &'f EngineId,
    /// The rows without receipts, because nobody keeps this look.
    pub seen: SeenAt<'f, 'a, Row>,
    pub coverage: &'f StateSourceCoverage,
}

/// Everybody who waits for the same thing.
struct Waiting<'a, Row, Own> {
    class: ActivityWaitClass,
    /// Who has waited longest, and what the engine sees in it.
    longest: (&'a Row, Own),
    rows: Vec<&'a Row>,
}

/// Says for each of them who had what they wait for. The most urgent one comes first. `seen_in` is what the engine sees in
/// a request that would open an incident.
pub fn shortages<N, L, Own>(
    read: SeenSessions<'_, '_, RequestPoint<N, L>>,
    classifier: &(impl BlockingClassifier + ?Sized),
    seen_in: impl Fn(&RequestPoint<N, L>) -> Vec<Own>,
) -> Result<Vec<LiveShortage>>
where
    N: NativeSessionDetails + Clone,
    L: ActivityLock + Clone,
    Own: OwnSignal,
{
    let waiting = waiting(read.seen.index.by_key().values().copied(), seen_in);
    if waiting.is_empty() {
        return Ok(Vec::new());
    }
    let look = Look::live_view(read.engine, read.seen.at)?;
    let keys = read.seen.index.by_key().keys().enumerate();
    let receipts = keys.map(|(place, key)| Ok((key, look.row(NativeRecordIdentity::Activity(key.clone()), place)?)));
    let receipts = receipts.collect::<Result<Vec<_>>>()?;
    let receipts: BTreeMap<_, _> = receipts.iter().map(|(key, receipt)| ((*key).clone(), receipt)).collect();
    let seen = read.seen.with_receipts(&receipts);
    let mut answers =
        waiting.into_iter().map(|one| one.answer(&seen, read.coverage, classifier)).collect::<Result<Vec<_>>>()?;
    answers.sort_by_key(|one| (Reverse(one.status), Reverse(one.longest_wait_ms), Reverse(one.waiters)));
    Ok(answers)
}

fn waiting<'a, N: 'a, L: 'a, Own: OwnSignal>(
    rows: impl Iterator<Item = &'a RequestPoint<N, L>>,
    seen_in: impl Fn(&RequestPoint<N, L>) -> Vec<Own>,
) -> Vec<Waiting<'a, RequestPoint<N, L>, Own>> {
    let mut all: Vec<Waiting<'a, RequestPoint<N, L>, Own>> = Vec::new();
    for row in rows {
        for signal in seen_in(row) {
            let Some(Contended::Shortage(class)) = signal.contended() else { continue };
            match all.iter_mut().find(|known| known.class == class) {
                Some(known) => {
                    known.rows.push(row);
                    if waited_ms(row) > waited_ms(known.longest.0) {
                        known.longest = (row, signal);
                    }
                }
                None => all.push(Waiting { class, longest: (row, signal), rows: vec![row] }),
            }
        }
    }
    all
}

impl<N: NativeSessionDetails + Clone, L: ActivityLock + Clone, Own: OwnSignal> Waiting<'_, RequestPoint<N, L>, Own> {
    fn answer(
        self,
        seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
        coverage: &StateSourceCoverage,
        classifier: &(impl BlockingClassifier + ?Sized),
    ) -> Result<LiveShortage> {
        let (request, signal) = &self.longest;
        let mut case = Case::default();
        case.merge(taking_part(seen, &request.key, Some(&Contended::Shortage(self.class)), classifier)?)?;
        let JudgedCase { participants, verdict, limitations, .. } = case.judge(signal.declared().responsible);
        let mut notes = about_poll(&participants, coverage);
        notes.extend(about_query_memory(seen, &request.key));
        notes.extend(limitations);
        if verdict.status == DerivedAttributionStatus::Unestablished {
            notes.extend(asked_by_a_collector(signal));
        }
        let waiters = self.rows.iter().map(|row| &row.key.session).collect::<BTreeSet<_>>().len();
        let waiters = u32::try_from(waiters).unwrap_or(u32::MAX);
        let longest = waited_ms(request);
        Ok(LiveShortage {
            waited_for: self.class,
            headline: headline(self.class, waiters, request).into(),
            waiters,
            longest_wait_ms: longest,
            status: blocking_status(waiters, longest.map(|ms| ms.get() as f64)),
            advice: advice::<N, L>(signal)?.map(Into::into),
            notes: notes.into_iter().map(Into::into).collect(),
            case: Box::new(DerivedCase::new(verdict, Vec::new(), participants)),
        })
    }
}

fn headline<N, L>(class: ActivityWaitClass, waiters: u32, longest: &RequestPoint<N, L>) -> Message {
    let of = match class {
        ActivityWaitClass::ExecutionGrant => "memory",
        ActivityWaitClass::CompilationAdmission => "compilation",
        ActivityWaitClass::LogRateGovernance => "log",
        ActivityWaitClass::WorkerQueue => "workers",
        ActivityWaitClass::SubtransactionMetadata
        | ActivityWaitClass::MultiTransactionMetadata
        | ActivityWaitClass::OwnPause => "other",
    };
    let wait = longest.wait.as_ref().and_then(|wait| wait.native_type.as_deref()).unwrap_or_default();
    let (timed, time) = measured(waited_ms(longest));
    message!(
        "view.case.live.short_of",
        n = waiters,
        count = MessageValue::Count(f64::from(waiters)),
        of = MessageValue::keyword(of),
        timed = timed,
        time = time,
        wait = MessageValue::name(wait)
    )
}

/// What an incident says as long as no answer has explained it.
fn advice<N: NativeSessionDetails, L: ActivityLock>(signal: &impl OwnSignal) -> Result<Option<Message>> {
    let open = Unexplained { issue: None, lifecycle: DiagnosticLifecycle::Active };
    Ok(match signal.unanswered(open, None::<SeenInPoll<'_, N, L, Infallible>>)? {
        OwnWords::AroundTheWait { action, .. } => Some(action),
        OwnWords::Whole(words) => words.action,
    })
}

/// The first of the reads that an incident about this wait asks for.
fn asked_by_a_collector(signal: &impl OwnSignal) -> Option<Message> {
    let Trigger::Own((_, Asks::Reads([read, ..]))) = signal.declared().trigger else { return None };
    Some(message!("view.case.live.answered_by", read = MessageValue::name(read)))
}

#[cfg(test)]
mod tests;
