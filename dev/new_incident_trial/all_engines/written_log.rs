//! A statement wrote far more of the log in an hour than it usually does.
use super::incident::{HourIncident, ShownBy, Words, amount, percent};
use crate::ledger::HeavyHour;
use culprit_check_kit::who;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
    workload::heavy::{HeavyMeasure, HeavyWork},
};
use culprit_protocol::recipes::SharedTrigger;

pub(super) static INCIDENT: HourIncident = HourIncident {
    trigger: SharedTrigger::LogHeavyStatement,
    looks_at: &[HeavyMeasure::LogBytes],
    // A quarter of the log, and at least a gigabyte of it.
    limit: HeavyHour { least: 1_073_741_824.0, ..HeavyHour::LIMIT },
    why: "it wrote far more of the log in an hour than in the hours before",
    responsible: who::MEASURED_STATEMENT,
    shown_by: ShownBy::EveryRun,
    words: Words {
        title: |work, minutes| match minutes {
            Some(minutes) => {
                message!("check.work_share.log.title_so_far", share = percent(work), minutes = minutes)
            }
            None => message!("check.work_share.log.title", share = percent(work)),
        },
        hour,
        hours_before: |work, read| {
            message!("check.work_share.log.before", highest = amount(work.measure, work.highest_before), read = read)
        },
        whole_hour: |work| {
            let (own, whole) = (amount(work.measure, work.own), amount(work.measure, work.whole));
            message!("check.work_share.log.finished", own = own, whole = whole, share = percent(work))
        },
        next_step: |_| message!("check.work_share.log.fix"),
        // The other sentences fit every kind of recorded work.
        ..super::time::INCIDENT.words
    },
};

fn hour(work: &HeavyWork, time: MessageValue, is_over: bool) -> Message {
    let (own, whole) = (amount(work.measure, work.own), amount(work.measure, work.whole));
    if is_over {
        message!("check.work_share.log.hour", time = time, own = own, whole = whole, share = percent(work))
    } else {
        message!("check.work_share.log.hour_so_far", time = time, own = own, whole = whole, share = percent(work))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gigabyte_of_the_log_is_the_least() {
        let kind = HourIncident::that_looks_at(HeavyMeasure::LogBytes);
        assert_eq!((kind.trigger, kind.limit.least), (SharedTrigger::LogHeavyStatement, 1_073_741_824.0));
    }
}
