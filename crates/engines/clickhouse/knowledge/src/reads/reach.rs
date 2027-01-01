//! How much of a log one statement goes over, and what a read does when the log has more.
use chrono::TimeDelta;
use culprit_model::{Error, ErrorDetail, Result, coverage::UnreadLog, error::DatabaseCode};
use culprit_protocol::CollectionStop;

use super::{Parameters, Read, Session, Window, instant};

/// So many rows and bytes may one statement go over. ClickHouse refuses one that needs more. Its time limit is the last
/// guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reach {
    pub rows: u64,
    pub bytes: u64,
    /// The statement asks for a time, so it can also ask for a shorter one.
    is_log: bool,
}

impl Reach {
    /// What the server has at this moment, or what a short log has of one query.
    pub const STATE: Self = Self { rows: 2_000_000, bytes: 128 << 20, is_log: false };

    /// A statement about one query of a log. The query has its own times, so there is no shorter one to ask for.
    pub(super) const fn one_query(rows: u64) -> Self {
        Self { is_log: false, ..Self::log(rows) }
    }

    /// A statement over a log. So many rows take it about one second of one core, and so do 768 MiB of long values. The
    /// numbers are from the oldest release that was measured, which needs up to three times as much as the newest.
    pub(super) const fn log(rows: u64) -> Self {
        Self { rows, bytes: 768 << 20, is_log: true }
    }
}

/// A read of a log that has too much for one statement asks for the next shorter one of these.
const SHORTER_MINUTES: [i64; 6] = [24 * 60, 6 * 60, 60, 15, 5, 1];

impl Window {
    pub fn length(&self) -> TimeDelta {
        self.end - self.start
    }

    /// The part of this window that ends with it and isn't longer.
    pub(super) fn at_most(&self, length: TimeDelta) -> Self {
        let start = self.end.checked_sub_signed(length).map_or(self.start, |start| start.max(self.start));
        Self { start, end: self.end }
    }

    /// What an answer for this window leaves out of the one that was wanted.
    pub(super) fn unread_of(&self, wanted: &Self) -> Option<UnreadLog> {
        (self.start > wanted.start).then(|| UnreadLog::Before { time: instant(self.start) })
    }
}

/// The limit that ended a statement, if one did. Its answer would have had a part of the rows at most. Whether the
/// statement has really ended, the session says.
pub(super) fn passed_limit(error: &Error) -> Option<CollectionStop> {
    match error.detail {
        // Culprit's clock starts first, so it often stops a statement just before ClickHouse does.
        Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)) => return Some(CollectionStop::TimedOut),
        Some(_) => return None,
        None => {}
    }
    match error.diagnostic()?.native_code()? {
        DatabaseCode::Number(158) => Some(CollectionStop::RowLimit),
        // What the statement reads, and the memory that it needs for it.
        DatabaseCode::Number(307 | 241) => Some(CollectionStop::ByteLimit),
        DatabaseCode::Number(159) => Some(CollectionStop::TimedOut),
        _ => None,
    }
}

/// The statement waited too long for a table that another one had locked. A shorter time wouldn't help it.
pub(super) fn waited_for_a_table(error: &Error) -> bool {
    error.diagnostic().and_then(|refused| refused.native_code()) == Some(DatabaseCode::Number(473))
}

/// What one capture has sent, and how far back it still looks.
pub struct Effort {
    sent: u32,
    most: u32,
    /// So many statements the rest of the capture still needs. A second try can't take them away.
    pub(super) kept: u32,
    /// Set when the server was too slow for a longer time. The next reads of this capture would only wait again.
    longest: TimeDelta,
}

impl Effort {
    pub fn of(most: u32) -> Self {
        Self { sent: 0, most, kept: 0, longest: TimeDelta::MAX }
    }

    pub fn sent(&self) -> u32 {
        self.sent
    }

    pub fn charge(&mut self) -> Result<()> {
        if self.sent >= self.most {
            return Err(CollectionStop::QueryLimit.error());
        }
        self.sent += 1;
        Ok(())
    }

    /// Whether one more statement may be sent although `kept` others have to follow it.
    pub(super) fn has_a_spare(&self, kept: u32) -> bool {
        self.sent.saturating_add(kept) < self.most
    }

    pub(super) fn charge_a_spare(&mut self, kept: u32) -> bool {
        self.has_a_spare(kept) && self.charge().is_ok()
    }

    /// Ask for the longest part of `window` that the read can go over. The answer is complete for the window that comes
    /// with it.
    pub(super) async fn read(
        &mut self,
        session: &impl Session,
        read: &Read,
        window: &Window,
        parameters: impl Fn(&Window) -> Result<Parameters> + Send,
    ) -> Result<(Vec<u8>, Window)> {
        let mut asked = window.at_most(if read.reach.is_log { self.longest } else { TimeDelta::MAX });
        loop {
            self.charge()?;
            let error = match session.query(read.sent(), parameters(&asked)?, read.reach).await {
                Ok(answer) => return Ok((answer, asked)),
                Err(error) => error,
            };
            let may_ask_again = read.reach.is_log && self.has_a_spare(self.kept);
            let limit = passed_limit(&error).filter(|_| may_ask_again);
            let shorter = SHORTER_MINUTES.into_iter().map(TimeDelta::minutes).find(|length| *length < asked.length());
            let (Some(limit), Some(shorter)) = (limit, shorter) else { return Err(error) };
            culprit_protocol::confirm_shutdown(session.shutdown(), Ok(()))?;
            if limit == CollectionStop::TimedOut {
                self.longest = shorter;
            }
            asked = asked.at_most(shorter);
        }
    }
}
