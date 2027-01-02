//! What InnoDB's list of the transactions lacks. The list is a copy, so it can be old, it's cut at 16 MiB, and some servers are
//! told to do without it. A counter of the server says how many wait, but not who.
use super::lists::{InnodbLists, LONG_QUEUE};
use crate::{
    lock_capture::RowLockList,
    reads::{Flavor, NativeEvidenceRow},
};
use culprit_model::Result;

/// What the polls before this one learned about the list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EarlierPolls {
    pub(crate) unlisted: UnlistedWaits,
    pub(crate) status: StatusTexts,
}

/// Whether the status text of InnoDB came in time while the list was left out.
///
/// The server can't limit the time of that statement. If the client gives up, its session is gone and the poll with it. So
/// after an answer that didn't come, some polls do without it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatusTexts {
    polls_without: u32,
}

impl StatusTexts {
    const POLLS_WITHOUT: u32 = 20;

    /// Counts as unanswered until [`Self::answered`].
    pub(crate) fn may_ask(&mut self) -> bool {
        if self.polls_without > 0 {
            self.polls_without -= 1;
            return false;
        }
        self.polls_without = Self::POLLS_WITHOUT;
        true
    }

    pub(crate) fn answered(&mut self) {
        self.polls_without = 0;
    }
}

pub(super) const NOW: &str = "row_waits_now";
const LISTED: &str = "row_waits_listed";

/// How many sessions of the server wait for a row at this moment. It's always new, and any login may ask.
///
/// Before 8.3, MySQL's counter can stay too high for as long as the server runs, although nobody waits (its bug 112532), or
/// fall below zero and then be just below 2^64. Whoever waits also runs, so there are never more than those.
pub(crate) fn waits_now(flavor: Flavor) -> String {
    let status = match flavor {
        Flavor::Mysql => "performance_schema.global_status",
        Flavor::Mariadb => "information_schema.GLOBAL_STATUS",
    };
    format!(
        "(SELECT MIN(IF(CAST(VARIABLE_VALUE AS UNSIGNED)>>63,CAST(0 AS UNSIGNED),CAST(VARIABLE_VALUE AS UNSIGNED))) FROM {status} \
         WHERE VARIABLE_NAME IN ('Innodb_row_lock_current_waits','Threads_running'))"
    )
}

/// How many wait now, and how many of them the list has.
///
/// InnoDB renews the list only after nobody has read it for 100 ms, so another tool that asks for it more often keeps it
/// old. Both numbers together cost MySQL 8 about 2 ms of CPU, also with 1,000 waiters.
pub(crate) fn waits_now_and_listed(lists: InnodbLists) -> String {
    format!("{} AS {NOW},{} AS {LISTED}", waits_now(lists.flavor()), lists.listed())
}

/// The same for a read that may not see the list.
pub(crate) fn only_waits_now(flavor: Flavor) -> String {
    format!("{} AS {NOW}", waits_now(flavor))
}

/// How many more wait than the list has. `None` if nobody asked for both numbers, or without the list.
pub(crate) fn surplus(row: &impl NativeEvidenceRow) -> Result<Option<u64>> {
    Ok(now_and_listed(row)?.map(|(now, listed)| now.saturating_sub(listed)))
}

/// How many wait, in an answer that says it.
pub(crate) fn waiting(row: &impl NativeEvidenceRow) -> Result<Option<u64>> {
    if row.has_column(NOW) { row.unsigned(NOW) } else { Ok(None) }
}

/// How many wait now, and how many of them the list has. `None` in a read that didn't ask, or without the list.
fn now_and_listed(row: &impl NativeEvidenceRow) -> Result<Option<(u64, u64)>> {
    let Some(now) = waiting(row)?.filter(|_| row.has_column(LISTED)) else { return Ok(None) };
    Ok(row.unsigned(LISTED)?.map(|listed| (now, listed)))
}

/// Only so many waits can fill the list of MySQL 8.
const FULL_LIST: u64 = 1_000;

/// Why some of those who wait can be missing in the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListGap {
    /// The server cut it.
    Cut { listed: u32, waiting: u32 },
    /// The server was told to do without it, because everybody else would have to wait until it's done.
    LeftOut { waiting: u32 },
}

impl ListGap {
    /// How many wait if they are too many for the list, or for this login, which may not see it.
    pub(crate) fn too_many(row: &impl NativeEvidenceRow) -> Result<Option<u32>> {
        if row.has_column(LISTED) {
            let gap = Self::of(row)?;
            return Ok(gap.and_then(|gap| if let Self::LeftOut { waiting } = gap { Some(waiting) } else { None }));
        }
        let waiting = waiting(row)?.filter(|waiting| *waiting > u64::from(LONG_QUEUE));
        Ok(waiting.map(|waiting| u32::try_from(waiting).unwrap_or(u32::MAX)))
    }

    /// `None` if the list is whole, or if the read didn't ask for both numbers.
    pub(crate) fn of(row: &impl NativeEvidenceRow) -> Result<Option<Self>> {
        let count = |count| u32::try_from(count).unwrap_or(u32::MAX);
        let Some(now) = waiting(row)?.filter(|_| row.has_column(LISTED)) else { return Ok(None) };
        Ok(match row.unsigned(LISTED)? {
            None => Some(Self::LeftOut { waiting: count(now) }),
            // Others begin to wait and stop between the two numbers.
            Some(listed) if now >= FULL_LIST && listed < now - now / 20 => {
                Some(Self::Cut { listed: count(listed), waiting: count(now) })
            }
            Some(_) => None,
        })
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
        let surplus = surplus(row)?.unwrap_or(0);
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

/// The transactions in which these threads wait for a row, from the list of locks, which is always new. Bind the threads.
///
/// The thread beside a lock on a row can be another one, after the session whose rows split its page. So the first question
/// also looks at the lock on the table. Such an entry of somebody else hides who waits, so the second one begins with the
/// table. It misses a session that prepared a transaction and waits in the next one. Tried on 8.0.46 and 8.4.11.
///
/// Asked for all of them at once, the server puts every waiter together with everybody ahead of it: 0.6 s of CPU with 1,000
/// waiters for one row. One thread costs 2 to 4 ms.
pub fn waiting_threads_query(threads: usize) -> String {
    let threads = vec!["?"; threads].join(",");
    format!(
        "/* culprit */ SELECT t.THREAD_ID AS thread_id,COALESCE(
        (SELECT w.REQUESTING_ENGINE_TRANSACTION_ID FROM performance_schema.data_lock_waits w
          WHERE w.REQUESTING_THREAD_ID=t.THREAD_ID AND (SELECT o.THREAD_ID FROM performance_schema.data_locks o
            WHERE o.ENGINE_TRANSACTION_ID=w.REQUESTING_ENGINE_TRANSACTION_ID AND o.ENGINE=w.ENGINE AND o.LOCK_TYPE='TABLE'
            LIMIT 1)=t.THREAD_ID LIMIT 1),
        (SELECT w.REQUESTING_ENGINE_TRANSACTION_ID FROM performance_schema.data_lock_waits w
          WHERE w.REQUESTING_ENGINE_TRANSACTION_ID=(SELECT o.ENGINE_TRANSACTION_ID FROM performance_schema.data_locks o
            WHERE o.THREAD_ID=t.THREAD_ID AND o.LOCK_TYPE='TABLE' LIMIT 1) LIMIT 1)) AS waits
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
    use crate::reads::session::{Rec, Value};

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
    fn a_list_with_more_than_the_counter_says_nothing() {
        for (now, listed) in [(1, 2), (0, 0)] {
            assert_eq!(asked(&mut UnlistedWaits::default(), 5, now, listed), 0, "{now} {listed}");
        }
        assert!(!UnlistedWaits::default().has_to_ask(&Rec::from_values(vec![])).unwrap(), "this read didn't ask");
    }

    #[test]
    fn a_list_that_was_cut_and_one_that_was_left_out_have_both_numbers() {
        let gap = |now: u64, listed: Value| {
            ListGap::of(&Rec::from_values(vec![(NOW, now.into()), (LISTED, listed)])).unwrap()
        };
        assert_eq!(gap(1_001, 364u64.into()), Some(ListGap::Cut { listed: 364, waiting: 1_001 }));
        assert_eq!(gap(1_500, Value::Null), Some(ListGap::LeftOut { waiting: 1_500 }));
        for (now, listed) in [(1_500, 1_500u64), (1_500, 1_430), (999, 300), (0, 0)] {
            assert_eq!(gap(now, listed.into()), None, "{now} {listed}");
        }
        for unasked in [vec![], vec![(NOW, 1_500u64.into())]] {
            assert_eq!(ListGap::of(&Rec::from_values(unasked)).unwrap(), None);
        }
    }
}
