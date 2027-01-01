//! A statement needed far more of an hour than it usually does: of all recorded run time, or of one kind of wait.
use super::{
    incident::{HourIncident, ShownBy, Words, amount, percent},
    kind,
};
use crate::ledger::HeavyHour;
use culprit_check_kit::who;
use culprit_model::{
    WaitClass,
    i18n::{Message, MessageValue},
    message,
    workload::heavy::{HeavyMeasure, HeavyWork},
};
use culprit_protocol::recipes::SharedTrigger;

/// CPU time is in the run time already, and the waits without a class don't say what the statement waited for.
const LOOKS_AT: [HeavyMeasure; WaitClass::ALL.len() - 1] = {
    let mut all = [HeavyMeasure::Elapsed; WaitClass::ALL.len() - 1];
    let (mut class, mut next) = (0, 1);
    while class < WaitClass::ALL.len() {
        if !matches!(WaitClass::ALL[class], WaitClass::Cpu | WaitClass::Other) {
            all[next] = HeavyMeasure::Wait { class: WaitClass::ALL[class] };
            next += 1;
        }
        class += 1;
    }
    assert!(next == all.len());
    all
};

pub(super) static INCIDENT: HourIncident = HourIncident {
    trigger: SharedTrigger::HeavyStatement,
    looks_at: &LOOKS_AT,
    limit: HeavyHour::LIMIT,
    why: "it needed far more of an hour than in the hours before",
    responsible: who::HEAVY_STATEMENT,
    shown_by: ShownBy::EveryRun,
    words: Words {
        title: |work, minutes| match minutes {
            Some(minutes) => message!(
                "check.work_share.incident.title_so_far",
                share = percent(work),
                of = of(work.measure),
                minutes = minutes
            ),
            None => message!("check.work_share.incident.title", share = percent(work), of = of(work.measure)),
        },
        hour,
        hours_before: |work, read| {
            if work.highest_before == 0 {
                message!("check.work_share.incident.new", read = read)
            } else {
                let highest = amount(work.measure, work.highest_before);
                message!("check.work_share.incident.before", highest = highest, read = read)
            }
        },
        lost_part: || message!("check.work_share.incident.part"),
        whole_hour: |work| {
            message!(
                "check.work_share.incident.finished",
                share = percent(work),
                of = of(work.measure),
                own = amount(work.measure, work.own),
                whole = amount(work.measure, work.whole)
            )
        },
        small_in_the_end: |limit| message!("check.work_share.incident.finished_small", limit = limit),
        normal_by_now: |since, quiet| message!("check.work_share.incident.normal", since = since, quiet = quiet),
        over: |since, until| message!("check.work_share.incident.over", since = since, until = until),
        next_step: |work| message!("check.work_share.fix", of = MessageValue::keyword(kind_of(work.measure))),
        not_known: None,
    },
};

fn hour(work: &HeavyWork, time: MessageValue, is_over: bool) -> Message {
    let (share, of) = (percent(work), of(work.measure));
    let (own, whole) = (amount(work.measure, work.own), amount(work.measure, work.whole));
    if is_over {
        message!("check.work_share.incident.hour", time = time, share = share, of = of, own = own, whole = whole)
    } else {
        message!("check.work_share.incident.hour_so_far", time = time, share = share, of = of, own = own, whole = whole)
    }
}

fn of(measure: HeavyMeasure) -> Message {
    message!("check.work_share.of", of = MessageValue::keyword(kind_of(measure)))
}

fn kind_of(measure: HeavyMeasure) -> &'static str {
    measure.work().map_or("other", kind)
}
