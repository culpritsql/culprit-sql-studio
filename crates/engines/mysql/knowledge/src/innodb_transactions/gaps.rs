//! Who waits for a row, but isn't in InnoDB's list of the transactions. The list is a copy, so it can be old, and it's cut at
//! 16 MiB. A counter of the server says that somebody is missing, but not who.
use super::LOCK_WAIT;
use crate::{
    lock_capture::RowLockList,
    reads::{Flavor, NativeEvidenceRow},
};
use culprit_model::Result;

/// What the polls before this one learned about the list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EarlierPolls {
    pub(crate) unlisted: UnlistedWaits,
    pub(crate) cut: CutList,
}

const NOW: &str = "row_waits_now";
const LISTED: &str = "row_waits_listed";

/// How many sessions of the server wait for a row at this moment.
fn waits_now(flavor: Flavor) -> String {
    let status = match flavor {
        Flavor::Mysql => "performance_schema.global_status",
        Flavor::Mariadb => "information_schema.GLOBAL_STATUS",
    };
    format!(
        "(SELECT CAST(VARIABLE_VALUE AS UNSIGNED) FROM {status}
        WHERE VARIABLE_NAME='Innodb_row_lock_current_waits') AS {NOW}"
    )
}

/// The same, for a poll that can do without the list.
pub(crate) fn waits_now_query(flavor: Flavor) -> String {
    format!("/* culprit */ SELECT {}", waits_now(flavor))
}

/// How many wait now, and how many of them the list has.
///
/// InnoDB renews the list only after nobody has read it for 100 ms, so another tool that asks for it more often keeps it
/// old. The counter is always new. Both together cost MySQL 8 about 2 ms of CPU, also with 1,000 waiters.
pub(crate) fn waits_now_and_listed(flavor: Flavor) -> String {
    format!(
        "{},
        (SELECT COUNT(*) FROM information_schema.INNODB_TRX WHERE trx_state='{LOCK_WAIT}') AS {LISTED}",
        waits_now(flavor)
    )
}

/// The counter can also fall below zero. The server then sends the number that is just as far below 2^64.
fn counted(row: &impl NativeEvidenceRow) -> Result<Option<u64>> {
    if !row.has_column(NOW) {
        return Ok(None);
    }
    Ok(row.unsigned(NOW)?.filter(|now| i64::try_from(*now).is_ok()))
}

/// How many wait now, and how many of them the list has. `None` in a read that didn't ask.
fn now_and_listed(row: &impl NativeEvidenceRow) -> Result<Option<(u64, u64)>> {
    let Some(now) = counted(row)? else { return Ok(None) };
    Ok(row.unsigned(LISTED)?.map(|listed| (now, listed)))
}

/// Only so many waits can fill the list.
const LONG_QUEUE: u64 = 1_000;

/// How much of its list the server left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    /// So many of those who wait are in the list.
    pub listed: u32,
    /// So many wait.
    pub waiting: u32,
}

impl Cut {
    /// `None` if the list is whole, or if the read didn't ask for both numbers.
    pub(crate) fn of(row: &impl NativeEvidenceRow) -> Result<Option<Self>> {
        // Others begin to wait and stop between the two numbers.
        let is_cut = |(now, listed): &(u64, u64)| *now >= LONG_QUEUE && *listed < now - now / 20;
        let count = |count| u32::try_from(count).unwrap_or(u32::MAX);
        let numbers = now_and_listed(row)?.filter(is_cut);
        Ok(numbers.map(|(now, listed)| Self { listed: count(listed), waiting: count(now) }))
    }
}

/// Waits that the server counts and doesn't list.
///
/// Before 8.3, MySQL's counter can stay too high for as long as the server runs, although nobody waits (its bug 112532).
/// Then the requests that run longest would be asked in every poll, always in vain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnlistedWaits {
    /// So many were asked about without finding one of them.
    surplus: u64,
    /// In how many polls in a row.
    in_vain: u32,
}

impl UnlistedWaits {
    /// After so many polls in vain, the surplus is this server's ordinary one.
    const ORDINARY_AFTER: u32 = 3;
    /// An ordinary surplus can hide a new wait if an old one ended at the same time. So it's asked about now and then.
    const ASKED_EVERY: u32 = 10;

    /// Whether this poll has to ask who they are.
    pub(crate) fn has_to_ask(&mut self, row: &impl NativeEvidenceRow) -> Result<bool> {
        let surplus = now_and_listed(row)?.map_or(0, |(now, listed)| now.saturating_sub(listed));
        if surplus == 0 || surplus > self.surplus {
            *self = Self { surplus, in_vain: 0 };
        }
        let ordinary = self.in_vain >= Self::ORDINARY_AFTER && !self.in_vain.is_multiple_of(Self::ASKED_EVERY);
        if ordinary {
            self.in_vain = self.in_vain.saturating_add(1);
        }
        Ok(surplus > 0 && !ordinary)
    }

    pub(crate) fn asked(&mut self, found: bool) {
        *self = if found { Self::default() } else { Self { in_vain: self.in_vain.saturating_add(1), ..*self } };
    }
}

/// A list that the server cut because it needs more than 16 MiB. It has every waiter together with everybody ahead of them,
/// so that happens from about 1,450 waiters for one row on.
///
/// MariaDB and MySQL 5.7 then write a warning into the server's log for each read. So as long as the queue is that long,
/// most polls do without the list, and say that they don't know who waits for a row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CutList {
    /// The list was cut, and in so many polls it's read again.
    again_in: u32,
}

impl CutList {
    const READ_EVERY: u32 = 4;

    /// Whether the last poll that read the list found it cut.
    pub(crate) fn was_cut(self) -> bool {
        self.again_in > 0
    }

    /// Whether this poll reads the list again, after the server said how many wait now.
    pub(crate) fn is_read_again(&mut self, row: &impl NativeEvidenceRow) -> Result<bool> {
        let is_long = counted(row)?.is_some_and(|now| now >= LONG_QUEUE);
        self.again_in = if is_long { self.again_in.saturating_sub(1) } else { 0 };
        Ok(self.again_in == 0)
    }

    /// Whether the list of this poll is cut.
    pub(crate) fn look_at(&mut self, row: &impl NativeEvidenceRow) -> Result<bool> {
        let is_cut = Cut::of(row)?.is_some();
        self.again_in = if is_cut { Self::READ_EVERY } else { 0 };
        Ok(is_cut)
    }
}

/// Which of these threads wait for a row, from the list of locks, which is always new. Bind the threads.
///
/// Asked for all of them at once, the server puts every waiter together with everybody ahead of it: 0.6 s of CPU with 1,000
/// waiters for one row. One thread costs 2 to 3 ms.
pub fn waiting_threads_query(threads: usize) -> String {
    let threads = vec!["?"; threads].join(",");
    format!(
        "/* culprit */ SELECT t.THREAD_ID AS thread_id,(SELECT 1 FROM performance_schema.data_lock_waits w
        WHERE w.REQUESTING_THREAD_ID=t.THREAD_ID LIMIT 1) AS waits
        FROM performance_schema.threads t WHERE t.THREAD_ID IN ({threads})"
    )
}

/// Whether a request that waits for a row can be asked for by its thread.
pub(crate) fn can_ask_threads(flavor: Flavor, version: &str) -> bool {
    RowLockList::of(flavor, version) == RowLockList::PerformanceSchema
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::Rec;

    /// In how many of so many polls the requests are asked, always in vain.
    fn asked(earlier: &mut UnlistedWaits, polls: usize, now: u64, listed: u64) -> usize {
        let row = Rec::from_values(vec![(NOW, now.into()), (LISTED, listed.into())]);
        let ask = |_: &usize| {
            let asks = earlier.has_to_ask(&row).unwrap();
            if asks {
                earlier.asked(false);
            }
            asks
        };
        (0..polls).filter(ask).count()
    }

    #[test]
    fn a_counter_that_stays_too_high_is_ordinary_until_it_rises_again() {
        let mut earlier = UnlistedWaits::default();
        assert_eq!(asked(&mut earlier, 10, 2, 0), 3);
        assert_eq!(asked(&mut earlier, 101, 2, 0), 11, "now and then, a new wait may have taken an old one's place");
        assert_eq!(asked(&mut earlier, 5, 7, 5), 0, "five more wait, and the server lists them");
        assert_eq!(asked(&mut earlier, 5, 3, 0), 3, "one more than usual");
        assert_eq!(asked(&mut earlier, 1, 0, 0), 0);
        assert_eq!(asked(&mut earlier, 5, 2, 0), 3, "the counter was right in between");
    }

    #[test]
    fn a_wait_that_was_found_makes_the_next_poll_ask_too() {
        let row = Rec::from_values(vec![(NOW, 1u64.into()), (LISTED, 0u64.into())]);
        let mut earlier = UnlistedWaits::default();
        for _ in 0..20 {
            assert!(earlier.has_to_ask(&row).unwrap());
            earlier.asked(true);
        }
    }

    #[test]
    fn a_counter_below_zero_and_a_list_with_more_than_it_counts_say_nothing() {
        for (now, listed) in [(u64::MAX, 0), (u64::MAX - 3, 2), (1, 2), (0, 0)] {
            assert_eq!(asked(&mut UnlistedWaits::default(), 5, now, listed), 0, "{now} {listed}");
        }
        assert!(!UnlistedWaits::default().has_to_ask(&Rec::from_values(vec![])).unwrap(), "this read didn't ask");
    }

    #[test]
    fn a_cut_list_is_read_in_every_fourth_poll_until_the_queue_is_short() {
        let numbers = |now: u64, listed: u64| Rec::from_values(vec![(NOW, now.into()), (LISTED, listed.into())]);
        let only_now = |now: u64| Rec::from_values(vec![(NOW, now.into())]);
        let mut list = CutList::default();
        for (now, listed) in [(1_500, 1_500), (1_500, 1_430), (999, 300), (0, 0), (u64::MAX, 0)] {
            assert!(!list.look_at(&numbers(now, listed)).unwrap() && !list.was_cut(), "{now} {listed}");
        }
        for _ in 0..3 {
            assert!(list.look_at(&numbers(1_500, 1_017)).unwrap());
            let mut without = 0;
            while list.was_cut() && !list.is_read_again(&only_now(1_500)).unwrap() {
                without += 1;
            }
            assert_eq!(without, 3);
        }
        assert!(list.look_at(&numbers(1_500, 1_017)).unwrap());
        assert!(list.is_read_again(&only_now(12)).unwrap(), "the queue is gone, so the list is whole again");
        assert!(!list.was_cut());
    }
}
