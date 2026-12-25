//! What the incident of a statement says about the hour that opened it. Each share comes with both of its times.
use super::{kind, last_like_it};
use crate::ledger::{HeavyHour, is_normal_by_now};
use culprit_model::{
    UtcInstant,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    ledger::UtcHour,
    message,
    workload::{
        family::WorkExtent,
        heavy::{HeavyStatement, HeavyWork},
        share::WorkMeasure,
    },
};
use culprit_protocol::{derived_diagnosis::explanation::IncidentExplanation, diagnostic_revision::StatementRecurrence};

/// The first kind of work is the one with the largest share.
pub fn title(opened: &HeavyStatement) -> Option<Message> {
    let work = opened.work.first()?;
    Some(message!(
        "check.work_share.incident.title",
        share = MessageValue::Percent(work.ratio()),
        of = of(work.measure)
    ))
}

/// What it had of each kind of work, whether that is normal for it, and when it was last like this.
pub fn details(opened: &HeavyStatement) -> Vec<Message> {
    let details =
        |work: &HeavyWork| [hour(opened, work), before(work)].into_iter().chain(work.last.as_ref().map(last_like_it));
    let is_part = opened.work.iter().any(|work| work.extent == WorkExtent::AtLeast);
    let part = is_part.then(|| message!("check.work_share.incident.part"));
    opened.work.iter().flat_map(details).chain(part).collect()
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
pub fn normal_by_now(started: &UtcInstant, seen: &UtcInstant) -> Option<Message> {
    let last = UtcHour::containing(seen).earlier(1);
    is_normal_by_now(UtcHour::containing(started), last).then(|| {
        message!(
            "check.work_share.incident.normal",
            since = MessageValue::Timestamp(started.to_string()),
            quiet = MessageValue::Count(HeavyHour::LIMIT.quiet_hours as f64)
        )
    })
}

/// The quiet hours that ended it.
pub fn over(since: &UtcInstant, until: &UtcInstant) -> Message {
    let time = |at: &UtcInstant| MessageValue::Timestamp(at.to_string());
    message!("check.work_share.incident.over", since = time(since), until = time(until))
}

/// The database was restored or made anew before this time.
pub fn replaced(at: &UtcInstant) -> Message {
    message!("check.work_share.incident.replaced", time = MessageValue::Timestamp(at.to_string()))
}

pub fn next_step(opened: &HeavyStatement) -> Option<Message> {
    let measure = opened.work.first()?.measure;
    Some(message!("check.work_share.fix", of = MessageValue::keyword(kind(measure))))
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
        ..Default::default()
    }
}

fn hour(opened: &HeavyStatement, work: &HeavyWork) -> Message {
    message!(
        "check.work_share.incident.hour",
        time = MessageValue::Timestamp(opened.hour.to_string()),
        share = MessageValue::Percent(work.ratio()),
        of = of(work.measure),
        own = seconds(work.own_seconds),
        whole = seconds(work.whole_seconds)
    )
}

fn before(work: &HeavyWork) -> Message {
    let read = MessageValue::Count(f64::from(work.hours_read));
    if work.highest_before_seconds == 0 {
        return message!("check.work_share.incident.new", read = read);
    }
    message!("check.work_share.incident.before", highest = seconds(work.highest_before_seconds), read = read)
}

fn of(measure: WorkMeasure) -> Message {
    message!("check.work_share.of", of = MessageValue::keyword(kind(measure)))
}

fn seconds(seconds: u32) -> MessageValue {
    MessageValue::Duration(f64::from(seconds) * 1_000.0)
}

#[cfg(test)]
mod tests;
