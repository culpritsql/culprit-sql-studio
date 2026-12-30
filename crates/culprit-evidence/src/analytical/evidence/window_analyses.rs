//! Which analyses answer a window of one database, and in which order they are read: the one with the worst case first.
//! The warehouse chooses them with the ranking of its answer views. What it says here is a hint: every analysis is proven
//! from its own capture before a reader sees anything of it.
use super::{CollectedEvidenceMetrics, DamagedRowSet, damaged::Listed};
use crate::analytical::ranked_answers::CountedCase;
use culprit_model::{Result, UtcInstant, error_detail::DeliveryProblem, locate_error, valid_digest};
use culprit_protocol::derived_diagnosis::DerivedAnswerKind;
use serde_json::Value;

/// One page of them.
#[derive(Clone, Debug, Default)]
pub struct WindowAnalyses {
    pub listed: Vec<ListedAnalysis>,
    pub has_more: bool,
    pub counted: CountedWindow,
    pub charged_candidate_rows: u32,
    pub damaged: DamagedRowSet,
    pub metrics: CollectedEvidenceMetrics,
}

/// The whole window, however little of it is on one page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CountedWindow {
    pub cases: u32,
    /// Those that looked at the window, also when they found nothing.
    pub analyses: u32,
    /// Those of them that are about the database itself. The others are about one of its servers.
    pub own: u32,
    /// Those of them that announce more rows than the warehouse has, or don't say which time they looked at. What they found
    /// about this window isn't known yet.
    pub unread: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedAnalysis {
    pub range_id: String,
    /// The cases about which nobody says anything newer than this analysis.
    pub cases: Vec<CountedCase>,
    /// The cases of the window up to and with these.
    pub cases_until: u32,
}

impl ListedAnalysis {
    pub fn cases_before(&self) -> u32 {
        self.cases_until.saturating_sub(count(self.cases.len()))
    }
}

pub(super) fn decode(row: &[Value]) -> Result<(CountedWindow, ListedAnalysis)> {
    let [range_id, cases, analyses, own, unread, cases_until, held] = row else { return Err(locate_error!(invalid())) };
    let number = |value: &Value| {
        value.as_u64().and_then(|number| u32::try_from(number).ok()).ok_or_else(|| locate_error!(invalid()))
    };
    let [cases, analyses, own, unread] = [cases, analyses, own, unread].map(number);
    let counted = CountedWindow { cases: cases?, analyses: analyses?, own: own?, unread: unread? };
    let held: Vec<String> =
        held.as_str().and_then(|text| serde_json::from_str(text).ok()).ok_or_else(|| locate_error!(invalid()))?;
    let listed = ListedAnalysis {
        range_id: range_id
            .as_str()
            .filter(|id| valid_digest(id))
            .map(str::to_owned)
            .ok_or_else(|| locate_error!(invalid()))?,
        cases: held.iter().map(|case| decode_case(case)).collect::<Result<_>>()?,
        cases_until: number(cases_until)?,
    };
    let fits = count(listed.cases.len()) <= listed.cases_until && listed.cases_until <= counted.cases;
    if !fits || counted.unread.max(counted.own) > counted.analyses {
        return Err(locate_error!(invalid()));
    }
    Ok((counted, listed))
}

fn decode_case(text: &str) -> Result<CountedCase> {
    let invalid = || locate_error!(invalid());
    let [kind, case_id, seen_from, seen_until, readings]: [String; 5] =
        serde_json::from_str(text).map_err(|_| invalid())?;
    Ok(CountedCase {
        kind: serde_json::from_value::<DerivedAnswerKind>(kind.into()).map_err(|_| invalid())?,
        case_id,
        seen_from: UtcInstant::parse(&seen_from).map_err(|_| invalid())?,
        seen_until: UtcInstant::parse(&seen_until).map_err(|_| invalid())?,
        readings: readings.parse().map_err(|_| invalid())?,
    })
}

pub(super) fn page(page: Listed<(CountedWindow, ListedAnalysis)>) -> Result<WindowAnalyses> {
    let Listed { rows, has_more, charged_rows, damaged, metrics } = page;
    let counted = rows.first().map(|(counted, _)| *counted).unwrap_or_default();
    if rows.iter().any(|(other, _)| *other != counted) {
        return Err(locate_error!(invalid()));
    }
    let listed = rows.into_iter().map(|(_, listed)| listed).collect();
    Ok(WindowAnalyses { listed, has_more, counted, charged_candidate_rows: charged_rows, damaged, metrics })
}

fn count(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
