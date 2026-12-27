//! A saved statement snapshot and a borrowed original use the same point validation.
use super::{CountedStatements, StatementCounterRead};
use crate::NativeReadContext;
use culprit_model::{Result, coverage::StateSourceCoverage, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use ts_rs::TS;

/// The host binds a native sample only when its typed envelope names that same measurement.
pub trait StatementObservation {
    /// The statements of one record. None if it has none or one of them doesn't belong to it.
    fn counted_statements(&self) -> Option<CountedStatements<'_>>;
}

/// One source's original counter roster. A missing native clock/owner is never replaced by a metadata probe epoch.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementCounterSnapshot<Row> {
    pub source: String,
    pub context: Option<Box<NativeReadContext>>,
    pub coverage: StateSourceCoverage,
    pub observations: Vec<Row>,
}

impl<Row> StatementCounterSnapshot<Row> {
    pub fn unavailable(
        source: &str,
        error_code: culprit_model::error::ErrorCode,
        stopped: Option<CollectionStop>,
    ) -> Self {
        Self {
            source: source.into(),
            context: None,
            coverage: StateSourceCoverage::unavailable(source.into(), error_code, stopped),
            observations: vec![],
        }
    }
}
impl<Row: StatementObservation> StatementCounterSnapshot<Row> {
    pub fn read(&self, read_complete: bool) -> Result<StatementCounterRead<'_>> {
        StatementCounterRead::admit(
            &self.source,
            self.context.as_deref().map(Cow::Borrowed),
            &self.coverage,
            self.observations.iter().map(StatementObservation::counted_statements),
            read_complete,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.read(read_complete).is_ok()
    }
}
