use chrono::{DateTime, Utc};
use culprit_model::{EngineId, Error, OwnerVisitor, OwnerWalkResult, Result, UtcInstant, parse_utc_instant, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{CollectionBudget, CollectionSubject, EngineTypes, invalid_page};

pub const MAX_HISTORY_WINDOW_SECONDS: u32 = 86_400;

pub type Dataset<E> = DatasetFields<<E as EngineTypes>::Dataset>;
pub type Selection<E> = SelectionFields<<E as EngineTypes>::Target, <E as EngineTypes>::Dataset>;
pub type CollectionRequest<E> = CollectionRequestFields<Selection<E>>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[ts(rename = "Dataset", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DatasetFields<D> {
    StatementCounters,
    StatementDefinitions,
    Sequences,
    Cleanup,
    Operational,
    Replication,
    Settings,
    CurrentRequestWork,
    ReadableSecondaryRecovery,
    NativeFailures,
    Jobs,
    Tables,
    ForeignKeys,
    Columns,
    Statistics,
    Indexes,
    CheckConstraints,
    MaintenanceProgress,
    Objects,
    Triggers,
    Partitions,
    RetainedPlans,
    Native(D),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(rename = "Selection", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::check_structure)]
pub enum SelectionFields<T, D> {
    Snapshot {
        dataset: DatasetFields<D>,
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
        let invalid = || Error::invalid(t!("collection.invalid_interval"));
        let (from, until) = match self {
            Self::QueryHistory { from, until }
            | Self::ResourceHistory { from, until }
            | Self::DeadlockHistory { from, until } => (from, until),
            Self::Snapshot { .. } => return Err(invalid()),
        };
        let from = parse_utc_instant(from.as_str()).map_err(|_| invalid())?;
        let until = parse_utc_instant(until.as_str()).map_err(|_| invalid())?;
        if from >= until || until - from > chrono::Duration::seconds(i64::from(MAX_HISTORY_WINDOW_SECONDS)) {
            return Err(invalid());
        }
        Ok((from, until))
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
    fn validate_frame(&self) -> Result<()> {
        self.subject.validate()?;
        self.budget.validate()?;
        if matches!(self.subject, CollectionSubject::ConfiguredConnection { .. }) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }

    fn check_structure(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.validate_frame().is_ok())
    }
}

impl<T, D> CollectionRequestFields<SelectionFields<T, D>> {
    pub fn validate(&self) -> Result<()> {
        self.validate_frame()?;
        self.selection.validate()
    }
}
