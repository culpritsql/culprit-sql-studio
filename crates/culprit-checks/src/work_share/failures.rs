//! Far more runs of a statement failed in an hour than usually.
use super::incident::{HourIncident, ShownBy, Words, percent};
use crate::ledger::{Growth, HeavyHour};
use culprit_check_kit::{incident_limit::FailureLimit, who};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
    workload::heavy::{HeavyMeasure, HeavyWork},
};
use culprit_protocol::recipes::SharedTrigger;

/// A statement that fails equally often all day is a finding, and nobody has to get up for it. One that never failed is
/// new after a few hours, because most of these troubles begin with a deployment. If it did fail before, this is wrong
/// once: the next hours are compared with these failures.
const LIMIT: HeavyHour = HeavyHour {
    share: FailureLimit::STATEMENT.per_thousand as f64 / 1_000.0,
    least: FailureLimit::STATEMENT.runs as f64,
    growth: Growth { new_hours: HeavyHour::LIMIT.growth.earlier_hours, new_oldest_hours: 0, ..HeavyHour::LIMIT.growth },
    ..HeavyHour::LIMIT
};

pub(super) static INCIDENT: HourIncident = HourIncident {
    trigger: SharedTrigger::FailingStatement,
    looks_at: &[HeavyMeasure::FailedRuns],
    limit: LIMIT,
    why: "it failed far more often in an hour than in the hours before",
    responsible: who::STOPPED_STATEMENT,
    shown_by: ShownBy::FailedRuns,
    words: Words {
        title: |work, minutes| {
            let (failed, runs) = counts(work);
            match minutes {
                Some(minutes) => {
                    message!("check.work_share.failed.title_so_far", failed = failed, runs = runs, minutes = minutes)
                }
                None => message!("check.work_share.failed.title", failed = failed, runs = runs),
            }
        },
        hour,
        hours_before: |work, read| {
            if work.highest_before == 0 {
                message!("check.work_share.failed.new", read = read)
            } else {
                message!("check.work_share.failed.before", highest = count(work.highest_before), read = read)
            }
        },
        lost_part: || message!("check.work_share.failed.part"),
        whole_hour: |work| {
            let (failed, runs) = counts(work);
            message!("check.work_share.failed.finished", failed = failed, runs = runs, share = percent(work))
        },
        small_in_the_end: |limit| message!("check.work_share.failed.finished_small", limit = limit),
        normal_by_now: |since, quiet| message!("check.work_share.failed.normal", since = since, quiet = quiet),
        over: |since, until| message!("check.work_share.failed.over", since = since, until = until),
        next_step: |_| message!("check.work_share.failed.fix"),
        // Whoever held a lock can be the reason why they failed. Only an error of the server itself would say so.
        not_known: Some(|| message!("view.case.limit.failed_without_error")),
    },
};

fn hour(work: &HeavyWork, time: MessageValue, is_over: bool) -> Message {
    let ((failed, runs), share) = (counts(work), percent(work));
    if is_over {
        message!("check.work_share.failed.hour", time = time, failed = failed, runs = runs, share = share)
    } else {
        message!("check.work_share.failed.hour_so_far", time = time, failed = failed, runs = runs, share = share)
    }
}

fn counts(work: &HeavyWork) -> (MessageValue, MessageValue) {
    (count(work.own), count(work.whole))
}

fn count(runs: u32) -> MessageValue {
    MessageValue::Count(f64::from(runs))
}

#[cfg(test)]
mod tests;
