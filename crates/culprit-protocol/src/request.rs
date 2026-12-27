use chrono::{DateTime, Utc};
use culprit_model::{EngineId, Error, OwnerVisitor, OwnerWalkResult, Result, UtcInstant, parse_utc_instant, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{CollectionBudget, CollectionSubject, EngineTypes, invalid_page};

pub const MAX_HISTORY_WINDOW_SECONDS: u32 = 86_400;

pub fn bounded_history_bounds(
    from: &str,
    until: &str,
    maximum_seconds: u32,
    invalid: fn() -> Error,
) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let parse = |value: &str| parse_utc_instant(value).map_err(|_| invalid());
    let (from, until) = (parse(from)?, parse(until)?);
    if from >= until || until - from > chrono::Duration::seconds(i64::from(maximum_seconds)) {
        return Err(invalid());
    }
    Ok((from, until))
}

pub fn history_bounds(from: &str, until: &str) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    bounded_history_bounds(from, until, MAX_HISTORY_WINDOW_SECONDS, || {
        Error::invalid(t!("collection.invalid_interval"))
    })
}

/// A connection attempt belongs to its configured route, even when it fails before a data target exists.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RequestBinding {
    Evidence,
    ConnectionAttempt,
}

impl RequestBinding {
    pub fn validate(self, subject: &CollectionSubject, budget: &CollectionBudget) -> Result<()> {
        subject.validate()?;
        budget.validate()?;
        if matches!(subject, CollectionSubject::ConfiguredConnection { .. }) != (self == Self::ConnectionAttempt) {
            return Err(culprit_model::locate_error!(invalid_page(), "telemetry.request.subject_selection"));
        }
        Ok(())
    }
}

use crate::dataset::{DatasetFields, DeclaredDataset};
pub type Dataset<E> = DatasetFields<DeclaredDataset<<E as EngineTypes>::Dataset>>;
pub type Selection<E> = SelectionFields<<E as EngineTypes>::Target, <E as EngineTypes>::Dataset>;
pub type CollectionRequest<E> = CollectionRequestFields<Selection<E>>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(rename = "Selection", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::check_structure)]
pub enum SelectionFields<T, D> {
    Snapshot {
        dataset: DatasetFields<DeclaredDataset<D>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        target: Option<T>,
    },
    QueryHistory {
        from: UtcInstant,
        until: UtcInstant,
    },
    ResourceHistory {
        from: UtcInstant,
        until: UtcInstant,
    },
    DeadlockHistory {
        from: UtcInstant,
        until: UtcInstant,
    },
}

impl<T, D> SelectionFields<T, D> {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Snapshot { .. } => Ok(()),
            _ => self.bounds().map(drop),
        }
    }

    pub fn bounds(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        let (from, until) = match self {
            Self::QueryHistory { from, until }
            | Self::ResourceHistory { from, until }
            | Self::DeadlockHistory { from, until } => (from, until),
            Self::Snapshot { .. } => return Err(Error::invalid(t!("collection.invalid_interval"))),
        };
        history_bounds(from.as_str(), until.as_str())
    }

    fn check_structure(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.validate().is_ok())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(rename = "CollectionRequest", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::check_structure)]
pub struct CollectionRequestFields<S> {
    pub subject: CollectionSubject,
    pub selection: S,
    pub budget: CollectionBudget,
}

impl<S> CollectionRequestFields<S> {
    /// The same request with no more than its recipe allows.
    pub fn within(&self, limit: &CollectionBudget) -> Self
    where
        S: Clone,
    {
        Self { budget: self.budget.intersection(limit), ..self.clone() }
    }

    pub(crate) fn validate_frame(&self, binding: RequestBinding) -> Result<()> {
        binding.validate(&self.subject, &self.budget)
    }

    fn check_structure(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        // An engine owner walk admits only evidence requests. Connection attempts never attach to an engine.
        visitor.check_integrity(self.validate_frame(RequestBinding::Evidence).is_ok())
    }
}

impl<T, D> CollectionRequestFields<SelectionFields<T, D>> {
    pub fn validate(&self) -> Result<()> {
        self.validate_frame(RequestBinding::Evidence)?;
        self.selection.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_within_a_limit_keeps_what_it_asks_and_takes_the_stricter_of_both_times() {
        let budget = |total_timeout_ms, statement_timeout_ms| CollectionBudget {
            total_timeout_ms,
            statement_timeout_ms,
            ..CollectionBudget::default()
        };
        let request =
            CollectionRequestFields { subject: CollectionSubject::Database, selection: 7, budget: budget(9_000, 500) };
        let expected = CollectionRequestFields { budget: budget(6_000, 500), ..request.clone() };
        assert_eq!(request.within(&budget(6_000, 1_500)), expected);
    }
}
