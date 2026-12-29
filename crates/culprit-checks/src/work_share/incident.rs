//! The incidents that one hour of a statement can open, and what each of them says about that hour.
//!
//! A kind is one [`HourIncident`] in a file of its own, and a line in [`KINDS`]. The ledger finds the hour, Core keeps the
//! incident and each surface shows it without knowing the kinds.
use super::{last_like_it, time};
use crate::{
    incidents::SharedIncident,
    ledger::{HeavyHour, is_normal_by_now},
};
use culprit_check_kit::incident_limit::IncidentLimit;
use culprit_model::{
    Unit, UtcInstant,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    ledger::{LedgerMeasure, UtcHour},
    message,
    workload::{
        family::WorkExtent,
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork, ReadPart},
        share::WorkMeasure,
    },
};
use culprit_protocol::{
    derived_diagnosis::{explanation::IncidentExplanation, responsibility::Responsibility},
    diagnostic_revision::{AfterRestart, IncidentRecovery, StatementRecurrence},
    recipes::SharedTrigger,
};

/// Every kind. One that isn't in this list opens nothing, and then the compiler says that nobody uses it.
static KINDS: &[&HourIncident] = &[
    // One line for each, in the order in which they are shown.
    &super::time::INCIDENT,
    &super::failures::INCIDENT,
];

/// What an hour of a statement has to be like to open an incident. Nothing in it has a default.
pub struct HourIncident {
    /// Its name. Each engine says in its `questions.rs` what it asks about it.
    pub trigger: SharedTrigger,
    /// One of these is enough. No other kind looks at them.
    pub looks_at: &'static [HeavyMeasure],
    /// So much of an hour it takes, so far above the hours before, and so many quiet hours end it.
    pub limit: HeavyHour,
    /// The limit in words.
    pub why: &'static str,
    /// Who or what can be responsible for it, what shows that, and what a reader is told as long as nobody is found.
    pub responsible: Responsibility,
    pub shown_by: ShownBy,
    pub words: Words,
}

/// Which runs of the statement show its trouble. Their queries and their rows belong to the incident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShownBy {
    EveryRun,
    FailedRuns,
}

/// The sentences of a kind.
pub struct Words {
    /// With the minutes that were read by then, if the hour wasn't over.
    pub title: fn(&HeavyWork, Option<MessageValue>) -> Message,
    /// What it had in the hour that started at this time, and whether that hour was over.
    pub hour: fn(&HeavyWork, MessageValue, bool) -> Message,
    /// What it had in one of the hours before, and how many of them were read.
    pub hours_before: fn(&HeavyWork, MessageValue) -> Message,
    pub lost_part: fn() -> Message,
    /// What the hour was like in the end, if the incident opened before that.
    pub whole_hour: fn(&HeavyWork) -> Message,
    /// It ended below this share.
    pub small_in_the_end: fn(MessageValue) -> Message,
    /// So much is normal since this time. So many quiet hours still end it.
    pub normal_by_now: fn(MessageValue, MessageValue) -> Message,
    /// It was quiet from the first to the second time.
    pub over: fn(MessageValue, MessageValue) -> Message,
    pub next_step: fn(&HeavyWork) -> Message,
    /// What the hours can't say about it.
    pub not_known: Option<fn() -> Message>,
}

/// What tells the incidents of one statement apart in their IDs.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum KindInId {
    /// The first two kinds had only this flag, and their IDs stay.
    IsAboutFailures(bool),
    Name(&'static str),
}

impl HourIncident {
    /// Of an incident that such an hour opened. The first kind of work is the one with the largest share.
    pub fn of(opened: &HeavyStatement) -> &'static Self {
        opened.work.first().map_or(&time::INCIDENT, |work| Self::that_looks_at(work.measure))
    }

    /// A wait that opens no incident alone is time too.
    pub(crate) fn that_looks_at(measure: HeavyMeasure) -> &'static Self {
        KINDS.iter().find(|kind| kind.looks_at.contains(&measure)).copied().unwrap_or(&time::INCIDENT)
    }

    pub(crate) fn all() -> impl Iterator<Item = &'static Self> {
        KINDS.iter().copied()
    }

    /// The hours of a source say themselves when the statement has been quiet for long enough, also after a restart.
    pub fn declared(&self) -> SharedIncident {
        SharedIncident {
            trigger: self.trigger,
            limit: IncidentLimit::Decided(self.why),
            responsible: self.responsible,
            over: IncidentRecovery::CompleteScope(AfterRestart::GoesOn),
            name: "other",
        }
    }

    pub fn in_id(&self) -> KindInId {
        match self.trigger {
            SharedTrigger::HeavyStatement => KindInId::IsAboutFailures(false),
            SharedTrigger::FailingStatement => KindInId::IsAboutFailures(true),
            other => KindInId::Name(other.name()),
        }
    }
}

/// Everything that can open an incident.
pub(crate) fn measures() -> impl Iterator<Item = HeavyMeasure> {
    HourIncident::all().flat_map(|kind| kind.looks_at).copied()
}

pub(crate) fn can_open(measure: LedgerMeasure) -> bool {
    measures().any(|one| LedgerMeasure::from(one) == measure)
}

/// Whether both are the same trouble of the same statement, as far as the same rules made both IDs.
pub fn is_same_trouble(one: &HeavyStatement, other: &HeavyStatement) -> bool {
    one.statement == other.statement
        && one.text_rules == other.text_rules
        && HourIncident::of(one).trigger == HourIncident::of(other).trigger
}

/// An incident is about one kind of trouble.
pub fn is_valid(opened: &HeavyStatement) -> bool {
    let kind = HourIncident::of(opened);
    opened.is_valid() && opened.work.iter().all(|work| kind.looks_at.contains(&work.measure))
}

/// `None` without any work, which no valid incident is.
pub fn title(opened: &HeavyStatement) -> Option<Message> {
    let minutes = opened.so_far.as_ref().map(|part| MessageValue::Count(f64::from(part.seconds.div_ceil(60))));
    Some((HourIncident::of(opened).words.title)(opened.work.first()?, minutes))
}

/// What it had of each kind of work, whether that is normal for it, and when it was last like this. If the hour wasn't
/// over yet, also how much of it was read by then.
pub fn details(opened: &HeavyStatement) -> Vec<Message> {
    let words = &HourIncident::of(opened).words;
    let of_work = |work: &HeavyWork| {
        let hour = (words.hour)(work, timestamp(&opened.hour), opened.so_far.is_none());
        let before = (words.hours_before)(work, MessageValue::Count(f64::from(work.hours_read)));
        [hour, before].into_iter().chain(work.last.as_ref().map(last_like_it))
    };
    let read = opened.so_far.iter().flat_map(read_so_far);
    opened.work.iter().flat_map(of_work).chain(read).chain(lost_part(&opened.work)).collect()
}

fn read_so_far(part: &ReadPart) -> impl Iterator<Item = Message> + use<> {
    let [from, until] = [&part.from, &part.until].map(|at| MessageValue::Timestamp(at.to_string()));
    let so_far = message!("check.work_share.incident.so_far", from = from, until = until);
    std::iter::once(so_far).chain(part.has_gaps().then(|| message!("check.work_share.incident.gaps")))
}

fn lost_part(work: &[HeavyWork]) -> Option<Message> {
    let lost = work.iter().find(|work| work.extent == WorkExtent::AtLeast)?;
    Some((HourIncident::that_looks_at(lost.measure).words.lost_part)())
}

/// What the hour that opened it was in the end. By then, its share can be too small for an incident.
pub fn whole_hour(work: &[HeavyWork]) -> Vec<Message> {
    let said = work.iter().flat_map(|work| {
        let HourIncident { limit, words, .. } = HourIncident::that_looks_at(work.measure);
        let small = || (words.small_in_the_end)(MessageValue::Percent(limit.share));
        std::iter::once((words.whole_hour)(work)).chain((work.ratio() < limit.share).then(small))
    });
    said.chain(lost_part(work)).collect()
}

/// The last pause of an incident that came back, and the one that was over before it began.
pub fn came_back(returned: &StatementRecurrence) -> Vec<Message> {
    let time = |at: &UtcInstant| MessageValue::Timestamp(at.to_string());
    let times = MessageValue::Count(f64::from(returned.times));
    let last = returned.pauses.last().map(|pause| {
        let (from, until) = (time(&pause.from), time(&pause.until));
        message!("check.work_share.incident.came_back", from = from, until = until, times = times)
    });
    let earlier = returned.earlier.as_ref();
    let earlier =
        earlier.map(|earlier| message!("check.work_share.incident.earlier", time = time(&earlier.last_seen_at)));
    last.into_iter().chain(earlier).collect()
}

/// Nobody fixed it for so long that so much is normal for the statement now. `started` is the hour in which the incident
/// opened or last came back, and `seen` the end of the last one it went on in.
pub fn normal_by_now(opened: &HeavyStatement, started: &UtcInstant, seen: &UtcInstant) -> Option<Message> {
    let last = UtcHour::containing(seen).earlier(1);
    let HourIncident { limit, words, .. } = HourIncident::of(opened);
    let said = || (words.normal_by_now)(timestamp(started), MessageValue::Count(limit.quiet_hours as f64));
    is_normal_by_now(UtcHour::containing(started), last).then(said)
}

/// The quiet hours that ended it.
pub fn over(opened: &HeavyStatement, since: &UtcInstant, until: &UtcInstant) -> Message {
    (HourIncident::of(opened).words.over)(timestamp(since), timestamp(until))
}

/// The database was restored or made anew before this time.
pub fn replaced(at: &UtcInstant) -> Message {
    message!("check.work_share.incident.replaced", time = MessageValue::Timestamp(at.to_string()))
}

pub fn next_step(opened: &HeavyStatement) -> Option<Message> {
    opened.work.first().map(HourIncident::of(opened).words.next_step)
}

pub fn verification() -> Message {
    message!("check.work_share.verify")
}

pub fn explanation(opened: &HeavyStatement) -> IncidentExplanation {
    IncidentExplanation {
        victim_summary: title(opened),
        claims: details(opened).into_iter().map(|said| (DerivedClaimKind::Observed, said)).collect(),
        action: next_step(opened),
        verify: Some(verification()),
        limitations: HourIncident::of(opened).words.not_known.map(|said| said()).into_iter().collect(),
        ..Default::default()
    }
}

pub(super) fn percent(work: &HeavyWork) -> MessageValue {
    MessageValue::Percent(work.ratio())
}

/// Whole seconds, megabytes or a number of something.
pub(super) fn amount(measure: HeavyMeasure, amount: u32) -> MessageValue {
    let amount = f64::from(amount) * measure.unit_size();
    match measure.work().map(WorkMeasure::unit) {
        Some(Unit::Ms) => MessageValue::Duration(amount),
        Some(Unit::Bytes) => MessageValue::Bytes(amount),
        _ => MessageValue::Count(amount),
    }
}

fn timestamp(at: &UtcInstant) -> MessageValue {
    MessageValue::Timestamp(at.to_string())
}

#[cfg(test)]
mod tests;
