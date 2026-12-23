use crate::sources;
use culprit_model::{Coverage, SourceState};

pub fn state(coverage: &Coverage) -> SourceState {
    coverage.outcomes().into_iter().find(|source| source.source == sources::CURRENT_REQUEST_MEMORY.name).unwrap().state
}
