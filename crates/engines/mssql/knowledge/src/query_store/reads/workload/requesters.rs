//! Optional Query Store enrichment. Keep the primary workload when query associations are unavailable.
use crate::{
    row::{NativeRow, integer},
    session::stops_remaining_reads,
};
use culprit_model::{Coverage, Result, i18n::Message};
use std::collections::BTreeSet;

const MAX_CANDIDATES: usize = 200;

#[derive(Clone, Default)]
pub(in crate::query_store::reads) struct Requesters {
    ids: BTreeSet<String>,
    limitation: Option<Message>,
}

impl Requesters {
    /// One extra native row distinguishes a complete result from a bounded prefix.
    pub(in crate::query_store::reads) const READ_LIMIT: usize = MAX_CANDIDATES + 1;

    pub(in crate::query_store::reads) fn decode(result: Result<Vec<NativeRow>>) -> Result<Self> {
        let rows = match result {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(_) => return Ok(Self::unavailable()),
        };
        let limitation = (rows.len() > MAX_CANDIDATES)
            .then(|| culprit_model::message!("provider.mssql.query_store.requesters_truncated"));
        let mut ids = BTreeSet::new();
        for row in rows.iter().take(MAX_CANDIDATES) {
            let Ok(id) = integer(row, "query_id") else { return Ok(Self::unavailable()) };
            if !ids.insert(id.to_string()) {
                return Ok(Self::unavailable());
            }
        }
        Ok(Self { ids, limitation })
    }

    fn unavailable() -> Self {
        Self {
            ids: BTreeSet::new(),
            limitation: Some(culprit_model::message!("provider.mssql.query_store.requesters_unavailable")),
        }
    }

    pub(super) fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    pub(super) fn record(&self, coverage: &mut Coverage) {
        if let Some(message) = &self.limitation {
            coverage.partial(&crate::sources::QUERY_STORE, message.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;
    use culprit_model::{Error, ErrorCode, SourceState};
    use culprit_protocol::CollectionStop;

    fn coverage(result: Result<Vec<NativeRow>>) -> Vec<culprit_model::SourceOutcome> {
        let mut coverage = Coverage::default();
        Requesters::decode(result).unwrap().record(&mut coverage);
        coverage.into_parts().3
    }

    #[test]
    fn unavailable_links_and_a_complete_empty_result_do_not_have_the_same_coverage() {
        assert!(coverage(Ok(vec![])).is_empty());
        let denied = coverage(Err(Error::new(ErrorCode::PermissionDenied, "permission denied")));
        assert_eq!(denied[0].state, SourceState::Partial);
        let invalid = coverage(Ok(vec![NativeRow::of(&[("query_id", Val::Null)])]));
        assert_eq!(invalid[0].state, SourceState::Partial);
        for cause in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::QueryLimit] {
            let err = Requesters::decode(Err(cause.error())).err().unwrap();
            assert_eq!(CollectionStop::from_error(&err), cause);
        }
    }

    #[test]
    fn only_the_first_two_hundred_candidates_are_eligible_and_the_extra_row_reports_partial_coverage() {
        let mut rows: Vec<_> = (1..=201).map(|id| NativeRow::of(&[("query_id", Val::Int(id))])).collect();
        let candidates = Requesters::decode(Ok(rows.clone())).unwrap();
        assert!(candidates.contains("200") && !candidates.contains("201"));
        assert_eq!(coverage(Ok(rows.clone()))[0].state, SourceState::Partial);
        rows.pop();
        assert!(coverage(Ok(rows)).is_empty());
    }
}
