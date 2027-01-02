//! Rows that a server sent and that can't be true. Each costs only itself: the rest of the list still counts.
use crate::i18n::Message;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Why a row was left out.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, crate::EngineOwners)]
#[serde(rename_all = "snake_case")]
#[engine_owners(api = crate)]
pub enum UnfitRow {
    /// Two of its values can't both be true.
    Impossible,
    /// The list already has a row for the same session, request or lock.
    ListedTwice,
    /// Another session has its number now, so this one ended while the server made its list.
    EndedSession,
}

/// How many rows were left out for one reason.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct UnfitRows {
    pub why: UnfitRow,
    pub rows: u32,
}

impl UnfitRows {
    /// Count one more row under its reason.
    pub fn record(counts: &mut Vec<Self>, why: UnfitRow) {
        Self { why, rows: 1 }.add_to(counts);
    }

    /// The same for the rows that another part of the read left out.
    pub fn add_to(self, counts: &mut Vec<Self>) {
        match counts.iter_mut().find(|count| count.why == self.why) {
            Some(count) => count.rows = count.rows.saturating_add(self.rows),
            None => counts.push(self),
        }
    }

    /// How many rows were left out for all the reasons together.
    pub fn total(counts: &[Self]) -> usize {
        counts.iter().map(|count| count.rows as usize).sum()
    }

    pub fn message(self, source: &str) -> Message {
        match self.why {
            UnfitRow::Impossible => {
                crate::message!("collection.unfit_rows.impossible", rows = self.rows, source = source)
            }
            UnfitRow::ListedTwice => {
                crate::message!("collection.unfit_rows.listed_twice", rows = self.rows, source = source)
            }
            UnfitRow::EndedSession => {
                crate::message!("collection.unfit_rows.ended_session", rows = self.rows, source = source)
            }
        }
    }

    /// Each reason once, and never for no row.
    pub(super) fn are_valid(counts: &[Self]) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        counts.iter().all(|count| count.rows > 0 && seen.insert(count.why))
    }
}
