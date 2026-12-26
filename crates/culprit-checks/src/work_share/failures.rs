//! What the incident of a statement says about its runs that failed.
use super::last_like_it;
use crate::ledger::HeavyHour;
use culprit_model::{
    UtcInstant,
    i18n::{Message, MessageValue},
    message,
    workload::{
        family::WorkExtent,
        heavy::{HeavyStatement, HeavyWork},
    },
};

/// `None` if this is about its time.
fn of(opened: &HeavyStatement) -> Option<&HeavyWork> {
    opened.work.first().filter(|_| opened.is_about_failures())
}

pub(super) fn title(opened: &HeavyStatement) -> Option<Message> {
    let (failed, runs) = counts(of(opened)?);
    Some(match &opened.so_far {
        Some(part) => {
            let minutes = MessageValue::Count(f64::from(part.seconds.div_ceil(60)));
            message!("check.work_share.failed.title_so_far", failed = failed, runs = runs, minutes = minutes)
        }
        None => message!("check.work_share.failed.title", failed = failed, runs = runs),
    })
}

pub(super) fn details(opened: &HeavyStatement) -> Vec<Message> {
    let Some(work) = of(opened) else { return Vec::new() };
    let (failed, runs) = counts(work);
    let (time, share) = (MessageValue::Timestamp(opened.hour.to_string()), MessageValue::Percent(work.ratio()));
    let hour = match opened.so_far {
        Some(_) => {
            message!("check.work_share.failed.hour_so_far", time = time, failed = failed, runs = runs, share = share)
        }
        None => message!("check.work_share.failed.hour", time = time, failed = failed, runs = runs, share = share),
    };
    [hour, before(work)].into_iter().chain(work.last.as_ref().map(last_like_it)).collect()
}

pub(super) fn lost_part(work: &HeavyWork) -> Option<Message> {
    (work.extent == WorkExtent::AtLeast).then(|| message!("check.work_share.failed.part"))
}

/// What the hour that opened it was in the end. By then, enough of its runs can have worked.
pub(super) fn whole_hour(work: &HeavyWork) -> impl Iterator<Item = Message> + use<> {
    let (failed, runs) = counts(work);
    let share = MessageValue::Percent(work.ratio());
    let whole = message!("check.work_share.failed.finished", failed = failed, runs = runs, share = share);
    let limit = HeavyHour::FAILURES.share;
    let small = || message!("check.work_share.failed.finished_small", limit = MessageValue::Percent(limit));
    std::iter::once(whole).chain((work.ratio() < limit).then(small))
}

pub(super) fn normal(opened: &HeavyStatement, started: &UtcInstant) -> Option<Message> {
    of(opened)?;
    Some(message!(
        "check.work_share.failed.normal",
        since = MessageValue::Timestamp(started.to_string()),
        quiet = MessageValue::Count(HeavyHour::FAILURES.quiet_hours as f64)
    ))
}

pub(super) fn over(opened: &HeavyStatement, since: MessageValue, until: MessageValue) -> Option<Message> {
    of(opened)?;
    Some(message!("check.work_share.failed.over", since = since, until = until))
}

pub(super) fn next_step(opened: &HeavyStatement) -> Option<Message> {
    of(opened)?;
    Some(message!("check.work_share.failed.fix"))
}

/// Whoever held a lock can be the reason why they failed. Only an error of the server itself would say so.
pub(super) fn without_errors(opened: &HeavyStatement) -> Option<Message> {
    of(opened)?;
    Some(message!("view.case.limit.failed_without_error"))
}

fn before(work: &HeavyWork) -> Message {
    let read = MessageValue::Count(f64::from(work.hours_read));
    if work.highest_before == 0 {
        return message!("check.work_share.failed.new", read = read);
    }
    let highest = MessageValue::Count(f64::from(work.highest_before));
    message!("check.work_share.failed.before", highest = highest, read = read)
}

fn counts(work: &HeavyWork) -> (MessageValue, MessageValue) {
    (MessageValue::Count(f64::from(work.own)), MessageValue::Count(f64::from(work.whole)))
}

#[cfg(test)]
mod tests;
