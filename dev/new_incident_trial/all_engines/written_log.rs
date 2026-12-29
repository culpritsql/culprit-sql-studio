//! What the incident of a statement says about the log that it wrote.
use culprit_model::{
    UtcInstant,
    i18n::{Message, MessageValue},
    message,
    workload::heavy::{HeavyMeasure, HeavyStatement, HeavyWork, ReadPart},
};

/// The log is a trouble of its own, beside the time.
pub(crate) fn apart(heavy: HeavyStatement) -> [HeavyStatement; 2] {
    let is_log = |work: &HeavyWork| work.measure == HeavyMeasure::LogBytes;
    let (log, rest) = heavy.work.iter().cloned().partition(is_log);
    [HeavyStatement { work: rest, ..heavy.clone() }, HeavyStatement { work: log, ..heavy }]
}

pub(super) fn title(work: &HeavyWork, so_far: Option<&ReadPart>) -> Message {
    let share = MessageValue::Percent(work.ratio());
    match so_far {
        Some(part) => {
            let minutes = MessageValue::Count(f64::from(part.seconds.div_ceil(60)));
            message!("check.work_share.log.title_so_far", share = share, minutes = minutes)
        }
        None => message!("check.work_share.log.title", share = share),
    }
}

pub(super) fn hour(work: &HeavyWork, started: &UtcInstant, is_part: bool) -> Message {
    let time = MessageValue::Timestamp(started.to_string());
    let (own, whole, share) = (megabytes(work.own), megabytes(work.whole), MessageValue::Percent(work.ratio()));
    if is_part {
        message!("check.work_share.log.hour_so_far", time = time, own = own, whole = whole, share = share)
    } else {
        message!("check.work_share.log.hour", time = time, own = own, whole = whole, share = share)
    }
}

pub(super) fn before(work: &HeavyWork) -> Message {
    let read = MessageValue::Count(f64::from(work.hours_read));
    message!("check.work_share.log.before", highest = megabytes(work.highest_before), read = read)
}

pub(super) fn finished(work: &HeavyWork) -> Message {
    let share = MessageValue::Percent(work.ratio());
    message!("check.work_share.log.finished", own = megabytes(work.own), whole = megabytes(work.whole), share = share)
}

pub(super) fn next_step() -> Message {
    message!("check.work_share.log.fix")
}

fn megabytes(amount: u32) -> MessageValue {
    MessageValue::Bytes(f64::from(amount) * 1_048_576.0)
}

#[cfg(test)]
mod tests {
    use super::HeavyMeasure;
    use crate::ledger::HeavyHour;

    #[test]
    fn a_gigabyte_of_the_log_is_the_least() {
        assert_eq!(HeavyHour::of(HeavyMeasure::LogBytes), HeavyHour::LOG);
    }
}
