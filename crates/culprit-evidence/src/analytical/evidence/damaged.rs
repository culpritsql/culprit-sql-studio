//! Rows of the archive that aren't what was published. Nobody is shown anything of them. One of them costs only itself: a
//! list goes on with the others and says how many it left out, and from when they are.
use culprit_model::{ErrorDetail, Result, UtcInstant, error_detail::DeliveryProblem};
use culprit_protocol::{DamagedRows, EvidenceGap, EvidenceGapReason};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// `None` if what was read is damaged. Every other failure stays one, such as a store that doesn't answer.
pub fn intact<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(read) => Ok(Some(read)),
        Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// What still says which capture a row is about, if the rest of it can't be read. For a list that names it first.
pub(super) fn named(row: &[Value]) -> Map<String, Value> {
    row.first().map(|range_id| ("RangeId".to_owned(), range_id.clone())).into_iter().collect()
}

/// The damaged rows that one answer has met, each of them once, however many reads came across it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DamagedRowSet {
    /// When each of them was recorded, by what still names it.
    rows: BTreeMap<RowName, Option<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RowName {
    /// Without a batch it is what describes the whole capture.
    Placed { range_id: String, batch_id: Option<String>, row_ordinal: Option<u32> },
    /// Nothing in the row says any more where it belongs.
    Lost { text: String },
}

impl DamagedRowSet {
    /// What describes the capture `range_id` is damaged.
    pub fn insert_capture(&mut self, range_id: &str, recorded_at: Option<&str>) {
        self.insert(RowName::Placed { range_id: range_id.into(), batch_id: None, row_ordinal: None }, recorded_at);
    }

    pub fn insert_row(&mut self, range_id: &str, batch_id: &str, row_ordinal: u32, recorded_at: Option<&str>) {
        let (batch_id, row_ordinal) = (Some(batch_id.into()), Some(row_ordinal));
        self.insert(RowName::Placed { range_id: range_id.into(), batch_id, row_ordinal }, recorded_at);
    }

    /// The damaged ones among what a read of this capture left out.
    pub fn insert_gaps(&mut self, range_id: &str, recorded_at: &str, gaps: &[EvidenceGap]) {
        for gap in gaps.iter().filter(|gap| gap.reason == EvidenceGapReason::Damaged) {
            let (batch_id, row_ordinal) = (gap.batch_id.clone(), gap.row_ordinal);
            self.insert(RowName::Placed { range_id: range_id.into(), batch_id, row_ordinal }, Some(recorded_at));
        }
    }

    /// A row of a list that can't be read. `values` is what its table says of it, if even that can be told.
    pub(super) fn insert_listed(&mut self, row: &[Value], values: Option<&Map<String, Value>>, clock: &str) {
        let text = |column: &str| values.and_then(|values| values.get(column)).and_then(Value::as_str);
        let row_ordinal = values.and_then(|values| values.get("RowOrdinal")).and_then(Value::as_u64);
        let name = match text("RangeId") {
            Some(range_id) => RowName::Placed {
                range_id: range_id.into(),
                batch_id: text("BatchId").map(str::to_owned),
                row_ordinal: row_ordinal.and_then(|ordinal| u32::try_from(ordinal).ok()),
            },
            None => RowName::Lost { text: Value::from(row.to_vec()).to_string() },
        };
        self.insert(name, text(clock));
    }

    /// A row about which nothing is left but this text.
    pub(super) fn insert_lost(&mut self, text: &str, recorded_at: Option<&str>) {
        self.insert(RowName::Lost { text: text.into() }, recorded_at);
    }

    fn insert(&mut self, name: RowName, recorded_at: Option<&str>) {
        let recorded_at = recorded_at.filter(|at| UtcInstant::parse(at).is_ok()).map(str::to_owned);
        let known = self.rows.entry(name).or_default();
        *known = known.take().or(recorded_at);
    }

    pub fn append(&mut self, other: &mut Self) {
        for (name, recorded_at) in std::mem::take(&mut other.rows) {
            self.insert(name, recorded_at.as_deref());
        }
    }

    /// What a person is told. `None` if there are none.
    pub fn told(&self) -> Option<DamagedRows> {
        if self.rows.is_empty() {
            return None;
        }
        let mut times: Vec<_> = self.rows.values().flatten().collect();
        times.sort_by_cached_key(|at| UtcInstant::parse(at).ok());
        Some(DamagedRows {
            rows: u32::try_from(self.rows.len()).unwrap_or(u32::MAX),
            from: times.first().map(|at| at.to_string()),
            until: times.last().map(|at| at.to_string()),
        })
    }
}

/// What the archive listed for one question. Nothing of it is proven yet.
pub(super) struct Listed<T> {
    /// Without the row beyond the page, which only says that there are more.
    pub(super) rows: Vec<T>,
    pub(super) has_more: bool,
    pub(super) charged_rows: u32,
    /// On this page, up to its last row that can be read. The next page begins after that one and tells of the others.
    pub(super) damaged: DamagedRowSet,
    pub(super) metrics: super::CollectedEvidenceMetrics,
}

#[cfg(test)]
impl<T> Listed<T> {
    pub(super) fn of(mut rows: Vec<T>, page_rows: u32) -> Self {
        let (charged_rows, has_more) = (rows.len() as u32, rows.len() > page_rows as usize);
        rows.truncate(page_rows as usize);
        Self { rows, has_more, charged_rows, damaged: DamagedRowSet::default(), metrics: Default::default() }
    }
}

#[cfg(test)]
mod tests;
