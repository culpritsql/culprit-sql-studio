//! How much of a window has arrived in the warehouse. A publication follows its data by some minutes, so whoever asks in
//! the middle of an incident can be earlier than the answer. The read then says until when there is data and when to look
//! again. What the warehouse says here isn't proven, so it only ever makes an answer less complete.
use super::{CountedWindow, DamagedRowSet};
use chrono::{DateTime, DurationRound, TimeDelta, Utc};
use culprit_model::{Result, UtcInstant, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{WarehouseWindowGap, WarehouseWindowQuery};
use serde_json::Value;

/// So many of the newest intervals of query history say how long one takes to arrive.
pub const RECENT_INTERVALS: usize = 24;
/// Query history that ended longer before the window than this isn't collected any more, so nobody waits for it.
pub const HISTORY_LOOKBACK_DAYS: u32 = 7;
/// With fewer intervals nobody can say what is usual.
const ENOUGH_INTERVALS: usize = 3;
/// Usual is what so many of ten intervals kept to. One that a restart held up doesn't change it.
const USUAL_IN_TEN: usize = 9;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowArrival {
    /// Intervals of query history in the window that no published analysis has as its input.
    pub unanalyzed_intervals: u32,
    /// Captures about the window. Analyses aren't among them.
    pub captures: u32,
    /// When the newest data of the database was collected, whatever it is about.
    pub collected_until: Option<UtcInstant>,
    /// The newest intervals of query history that were over when they were read, the newest first.
    pub history: Vec<ArrivedInterval>,
    /// The ones among them whose times can't be read. The others still say what is usual.
    pub damaged: DamagedRowSet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrivedInterval {
    pub from: UtcInstant,
    pub until: UtcInstant,
    /// When its first read was in the warehouse, or was collected if the warehouse has no time of arrival for it.
    pub arrived: UtcInstant,
}

impl WindowArrival {
    /// What the answer has to say about data that isn't there. `counted` are the analyses of the window, for a read that
    /// answers from them.
    pub fn gaps(
        &self,
        request: &WarehouseWindowQuery,
        counted: Option<CountedWindow>,
    ) -> Result<Vec<WarehouseWindowGap>> {
        let until = UtcInstant::parse(&request.window.until)?;
        let mut gaps = Vec::new();
        if let Some(counted) = counted {
            // What somebody found out about its server says nothing about the database itself.
            if counted.own == 0 {
                gaps.push(self.why_nobody_looked(&until));
            }
            if counted.unread > 0 {
                gaps.push(WarehouseWindowGap::UnreadAnalyses { analyses: counted.unread });
            }
            if self.unanalyzed_intervals > 0 {
                gaps.push(WarehouseWindowGap::UnanalyzedIntervals { intervals: self.unanalyzed_intervals });
            }
        }
        gaps.extend(self.missing_history(&until, &UtcInstant::parse(&request.as_of)?)?);
        Ok(gaps)
    }

    /// Every poll and every interval gets its analysis, so data without one is on its way and not a sign that nothing was
    /// found. Only a step of an incident that says nothing new gets none, and polls come more often than such a step alone
    /// could fill a window.
    fn why_nobody_looked(&self, window_until: &UtcInstant) -> WarehouseWindowGap {
        match self.collected_until.as_ref().filter(|newest| *newest < window_until) {
            _ if self.captures > 0 => WarehouseWindowGap::DataWithoutAnalysis,
            Some(newest) => WarehouseWindowGap::DataEndsEarlier { until: newest.clone() },
            None => WarehouseWindowGap::NoPublishedAnalyses,
        }
    }

    /// The next interval of the query history, if it is about this window, has ended and hasn't arrived.
    fn missing_history(&self, window_until: &UtcInstant, as_of: &UtcInstant) -> Result<Option<WarehouseWindowGap>> {
        let Some(newest) = self.history.first() else { return Ok(None) };
        let next_ends = newest.until.datetime() + (newest.until.datetime() - newest.from.datetime());
        if newest.until >= *window_until || next_ends > as_of.datetime() {
            return Ok(None);
        }
        let expected = self.usual_delay().map(|delay| UtcInstant::from_datetime(whole_minute(next_ends + delay)));
        let expected_by = expected.transpose()?;
        let is_late = expected_by.as_ref().is_some_and(|expected| expected <= as_of);
        Ok(Some(WarehouseWindowGap::HistoryNotArrived { until: newest.until.clone(), expected_by, is_late }))
    }

    fn usual_delay(&self) -> Option<TimeDelta> {
        let delay = |interval: &ArrivedInterval| interval.arrived.datetime() - interval.until.datetime();
        let mut delays: Vec<_> = self.history.iter().map(delay).collect();
        delays.sort_unstable();
        let place = (delays.len() * USUAL_IN_TEN).div_ceil(10);
        delays.get(place.checked_sub(1)?).filter(|_| delays.len() >= ENOUGH_INTERVALS).copied()
    }
}

/// The first whole minute that isn't before this time, because the texts have no seconds.
fn whole_minute(time: DateTime<Utc>) -> DateTime<Utc> {
    match time.duration_trunc(TimeDelta::minutes(1)) {
        Ok(start) if start < time => start + TimeDelta::minutes(1),
        _ => time,
    }
}

pub(super) fn decode(row: &[Value]) -> Result<WindowArrival> {
    let invalid = || locate_error!(DeliveryProblem::Integrity.error());
    let [unanalyzed, captures, newest, history] = row else { return Err(invalid()) };
    let number = |value: &Value| value.as_u64().and_then(|number| u32::try_from(number).ok()).ok_or_else(invalid);
    let instant = |text: &str| UtcInstant::parse(text).map_err(|_| invalid());
    let newest = newest.as_str().ok_or_else(invalid)?;
    let held: Vec<String> = history.as_str().and_then(|text| serde_json::from_str(text).ok()).ok_or_else(invalid)?;
    if held.len() > RECENT_INTERVALS {
        return Err(invalid());
    }
    let (mut history, mut damaged) = (Vec::with_capacity(held.len()), DamagedRowSet::default());
    for text in &held {
        // A row without one of its times has nothing in its place.
        let times: [Option<String>; 3] = serde_json::from_str(text).unwrap_or_default();
        let [from, until, arrived] = &times;
        let read = |time: &Option<String>| instant(time.as_deref()?).ok();
        match (read(from), read(until), read(arrived)) {
            (Some(from), Some(until), Some(arrived)) if from < until => {
                history.push(ArrivedInterval { from, until, arrived });
            }
            _ => damaged.insert_lost(text, arrived.as_deref()),
        }
    }
    history.sort_by_key(|interval| std::cmp::Reverse((interval.until.clone(), interval.from.clone())));
    Ok(WindowArrival {
        unanalyzed_intervals: number(unanalyzed)?,
        captures: number(captures)?,
        collected_until: (!newest.is_empty()).then(|| instant(newest)).transpose()?,
        history,
        damaged,
    })
}

#[cfg(test)]
mod tests;
