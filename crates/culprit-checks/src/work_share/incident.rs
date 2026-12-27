//! What the incident of a statement says about the hour that opened it. Each share comes with both of its times.
use super::{failures, kind, last_like_it};
use crate::ledger::{HeavyHour, is_normal_by_now};
use culprit_model::{
    UtcInstant,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    ledger::UtcHour,
    message,
    workload::{
        family::WorkExtent,
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork, ReadPart},
    },
};
use culprit_protocol::{derived_diagnosis::explanation::IncidentExplanation, diagnostic_revision::StatementRecurrence};

/// The first kind of work is the one with the largest share.
pub fn title(opened: &HeavyStatement) -> Option<Message> {
    if opened.is_about_failures() {
        return failures::title(opened);
    }
    let work = opened.work.first()?;
    let (share, of) = (MessageValue::Percent(work.ratio()), of(work.measure));
    Some(match &opened.so_far {
        Some(part) => {
            let minutes = MessageValue::Count(f64::from(part.seconds.div_ceil(60)));
            message!("check.work_share.incident.title_so_far", share = share, of = of, minutes = minutes)
        }
        None => message!("check.work_share.incident.title", share = share, of = of),
    })
}

/// What it had of each kind of work, whether that is normal for it, and when it was last like this. If the hour wasn't
/// over yet, also how much of it was read by then.
pub fn details(opened: &HeavyStatement) -> Vec<Message> {
    let details =
        |work: &HeavyWork| [hour(opened, work), before(work)].into_iter().chain(work.last.as_ref().map(last_like_it));
    let read = opened.so_far.iter().flat_map(read_so_far);
    let time = opened.work.iter().filter(|_| !opened.is_about_failures());
    failures::details(opened)
        .into_iter()
        .chain(time.flat_map(details))
        .chain(read)
        .chain(lost_part(&opened.work))
        .collect()
}

fn read_so_far(part: &ReadPart) -> impl Iterator<Item = Message> + use<> {
    let [from, until] = [&part.from, &part.until].map(|at| MessageValue::Timestamp(at.to_string()));
    let so_far = message!("check.work_share.incident.so_far", from = from, until = until);
    std::iter::once(so_far).chain(part.has_gaps().then(|| message!("check.work_share.incident.gaps")))
}

fn lost_part(work: &[HeavyWork]) -> Option<Message> {
    if let [work] = work
        && work.measure == HeavyMeasure::FailedRuns
    {
        return failures::lost_part(work);
    }
    let is_part = work.iter().any(|work| work.extent == WorkExtent::AtLeast);
    is_part.then(|| message!("check.work_share.incident.part"))
}

/// What the hour that opened it was in the end. By then, its share can be too small for an incident.
pub fn whole_hour(work: &[HeavyWork]) -> Vec<Message> {
    let limit = HeavyHour::LIMIT.share;
    let (failed, time): (Vec<_>, Vec<_>) = work.iter().partition(|work| work.measure == HeavyMeasure::FailedRuns);
    let said = time.into_iter().flat_map(|work| {
        let whole = message!(
            "check.work_share.incident.finished",
            share = MessageValue::Percent(work.ratio()),
            of = of(work.measure),
            own = seconds(work.own),
            whole = seconds(work.whole)
        );
        let small = || message!("check.work_share.incident.finished_small", limit = MessageValue::Percent(limit));
        std::iter::once(whole).chain((work.ratio() < limit).then(small))
    });
    failed.into_iter().flat_map(failures::whole_hour).chain(said).chain(lost_part(work)).collect()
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
    let time = || {
        message!(
            "check.work_share.incident.normal",
            since = MessageValue::Timestamp(started.to_string()),
            quiet = MessageValue::Count(HeavyHour::LIMIT.quiet_hours as f64)
        )
    };
    let is_normal = is_normal_by_now(UtcHour::containing(started), last);
    is_normal.then(|| failures::normal(opened, started).unwrap_or_else(time))
}

/// The quiet hours that ended it.
pub fn over(opened: &HeavyStatement, since: &UtcInstant, until: &UtcInstant) -> Message {
    let [since, until] = [since, until].map(|at| MessageValue::Timestamp(at.to_string()));
    let time = || message!("check.work_share.incident.over", since = since.clone(), until = until.clone());
    failures::over(opened, since.clone(), until.clone()).unwrap_or_else(time)
}

/// The database was restored or made anew before this time.
pub fn replaced(at: &UtcInstant) -> Message {
    message!("check.work_share.incident.replaced", time = MessageValue::Timestamp(at.to_string()))
}

pub fn next_step(opened: &HeavyStatement) -> Option<Message> {
    let time = || {
        let measure = opened.work.first()?.measure.work()?;
        Some(message!("check.work_share.fix", of = MessageValue::keyword(kind(measure))))
    };
    failures::next_step(opened).or_else(time)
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
        limitations: failures::without_errors(opened).into_iter().collect(),
        ..Default::default()
    }
}

fn hour(opened: &HeavyStatement, work: &HeavyWork) -> Message {
    let time = MessageValue::Timestamp(opened.hour.to_string());
    let (share, of) = (MessageValue::Percent(work.ratio()), of(work.measure));
    let (own, whole) = (seconds(work.own), seconds(work.whole));
    match opened.so_far {
        Some(_) => message!(
            "check.work_share.incident.hour_so_far",
            time = time,
            share = share,
            of = of,
            own = own,
            whole = whole
        ),
        None => {
            message!("check.work_share.incident.hour", time = time, share = share, of = of, own = own, whole = whole)
        }
    }
}

fn before(work: &HeavyWork) -> Message {
    let read = MessageValue::Count(f64::from(work.hours_read));
    if work.highest_before == 0 {
        return message!("check.work_share.incident.new", read = read);
    }
    message!("check.work_share.incident.before", highest = seconds(work.highest_before), read = read)
}

fn of(measure: HeavyMeasure) -> Message {
    let kind = measure.work().map_or("other", kind);
    message!("check.work_share.of", of = MessageValue::keyword(kind))
}

fn seconds(seconds: u32) -> MessageValue {
    MessageValue::Duration(f64::from(seconds) * 1_000.0)
}

#[cfg(test)]
mod tests;
