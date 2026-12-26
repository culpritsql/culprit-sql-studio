//! What was read about a window of one database besides its query history, in the order in which a reader with a limited
//! allowance takes it. First the catalogs that each query history is explained with. Then every kind of read takes its turn:
//! the newest capture of each, then the one before it, and so on. One that has rows comes before an empty one, and a small
//! one before a large one. The warehouse only names the captures. Each is proven from its own original.
use super::{CollectedEvidenceMetrics, PublishedResourceQuery};
use crate::delivery::contract::Contract;
use culprit_model::{Error, Result, UtcInstant, error_detail::DeliveryProblem, locate_error, valid_digest};
use culprit_protocol::{DatasetFields, MAX_COLLECTED_WINDOW_INPUTS};
use serde_json::Value;

/// No answer about a window takes more inputs.
pub const MAX_WINDOW_PARTS: u32 = MAX_COLLECTED_WINDOW_INPUTS as u32;

#[derive(Clone, Debug)]
pub struct WindowPartsQuery {
    pub window: PublishedResourceQuery,
    /// When the query histories were read. A catalog explains one only if it was there before.
    pub catalogs_as_of: Vec<UtcInstant>,
}

impl WindowPartsQuery {
    /// The names under which the catalogs are published.
    pub fn catalogs() -> Result<Vec<String>> {
        let name = |dataset| match serde_json::to_value(dataset) {
            Ok(Value::String(name)) => Ok(name),
            _ => Err(locate_error!(DeliveryProblem::Integrity.error())),
        };
        DatasetFields::<()>::CATALOGS.into_iter().map(name).collect()
    }

    pub fn validate(&self, contract: &Contract) -> Result<()> {
        self.window.validate(contract)?;
        let is_about_a_window = self.window.database.is_some() && self.window.selection.window.is_some();
        if !is_about_a_window || !(1..=MAX_COLLECTED_WINDOW_INPUTS).contains(&self.catalogs_as_of.len()) {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct WindowParts {
    pub range_ids: Vec<String>,
    pub has_more: bool,
    pub charged_candidate_rows: u32,
    pub metrics: CollectedEvidenceMetrics,
}

pub(super) fn decode(row: &[Value]) -> Result<String> {
    let [Value::String(range_id)] = row else { return Err(locate_error!(invalid())) };
    valid_digest(range_id).then(|| range_id.clone()).ok_or_else(|| locate_error!(invalid()))
}

pub(super) fn page(mut range_ids: Vec<String>, metrics: CollectedEvidenceMetrics) -> Result<WindowParts> {
    let mut named: Vec<_> = range_ids.iter().collect();
    named.sort();
    if named.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(locate_error!(invalid()));
    }
    let charged_candidate_rows = u32::try_from(range_ids.len()).map_err(|_| locate_error!(invalid()))?;
    let has_more = charged_candidate_rows > MAX_WINDOW_PARTS;
    range_ids.truncate(MAX_COLLECTED_WINDOW_INPUTS);
    Ok(WindowParts { range_ids, has_more, charged_candidate_rows, metrics })
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_capture_is_named_once_and_by_its_id_alone() {
        let ids = ["a".repeat(64), "b".repeat(64)];
        let read = |rows: &[Vec<Value>]| {
            let ids = rows.iter().map(|row| decode(row)).collect::<Result<Vec<_>>>()?;
            page(ids, CollectedEvidenceMetrics::default())
        };
        let parts = read(&[vec![json!(ids[1])], vec![json!(ids[0])]]).unwrap();
        assert_eq!(parts.range_ids, [ids[1].clone(), ids[0].clone()], "the warehouse decides the order");
        assert!(!parts.has_more && parts.charged_candidate_rows == 2);
        assert!(read(&[vec![json!(ids[0])], vec![json!(ids[0])]]).is_err());
        assert!(read(&[vec![json!("orders")]]).is_err());
        assert!(read(&[vec![json!(ids[0]), json!(1)]]).is_err());
    }

    #[test]
    fn a_list_that_is_longer_than_an_answer_says_so() {
        let ids = (0..=MAX_WINDOW_PARTS).map(|number| format!("{number:064x}")).collect();
        let parts = page(ids, CollectedEvidenceMetrics::default()).unwrap();
        assert!(parts.has_more);
        assert_eq!(parts.range_ids.len(), MAX_COLLECTED_WINDOW_INPUTS);
    }

    #[test]
    fn catalogs_have_the_names_under_which_they_are_published() {
        let names = WindowPartsQuery::catalogs().unwrap();
        for name in ["tables", "foreign-keys", "settings", "objects"] {
            assert!(names.iter().any(|known| known == name), "{name}: {names:?}");
        }
        assert!(!names.iter().any(|name| name == "operational"));
    }
}
