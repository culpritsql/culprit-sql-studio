//! Native owners compare the roster and definitions of two complete captures.
//! They identify the rows. The publisher binds those positions to the originals.
use super::CatalogRead;
use crate::{DatasetFields, NativeRecordIdentity};
use culprit_model::{
    derived_diagnosis::DerivedContextIssue,
    events::{EventAction, EventKind, EventTable},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogFamily {
    Tables,
    Columns,
    Indexes,
    Statistics,
}

impl CatalogFamily {
    pub fn of<D>(dataset: &DatasetFields<D>) -> Option<Self> {
        match dataset {
            DatasetFields::Tables => Some(Self::Tables),
            DatasetFields::Columns => Some(Self::Columns),
            DatasetFields::Indexes => Some(Self::Indexes),
            DatasetFields::Statistics => Some(Self::Statistics),
            _ => None,
        }
    }

    pub fn kind(self) -> EventKind {
        match self {
            Self::Tables | Self::Columns => EventKind::Table,
            Self::Indexes => EventKind::Index,
            Self::Statistics => EventKind::Statistics,
        }
    }

    pub fn subject(self, table: &EventTable, object: Option<&str>) -> Option<String> {
        match (self, object) {
            (Self::Tables, None) => Some(table.qualified()),
            (Self::Tables, _) => None,
            (_, Some(name)) if !name.is_empty() => Some(table.object_subject(name)),
            _ => None,
        }
    }

    pub fn accepts(self, key: &NativeRecordIdentity) -> bool {
        match self {
            Self::Columns => matches!(key, NativeRecordIdentity::ObjectDefinition { .. }),
            Self::Tables | Self::Indexes | Self::Statistics => matches!(key, NativeRecordIdentity::Operational { .. }),
        }
    }
}

pub struct CatalogChange {
    pub table: EventTable,
    pub object: Option<String>,
    pub rows: ChangedObject,
}

/// An absence is established by the comparison of the two complete lists.
/// Only the side on which a row exists can supply a row reference.
pub enum ChangedObject {
    Appeared { current: usize },
    Disappeared { previous: usize },
    Changed { previous: usize, current: usize },
}

impl ChangedObject {
    pub fn action(&self) -> EventAction {
        match self {
            Self::Appeared { .. } => EventAction::Created,
            Self::Disappeared { .. } => EventAction::Dropped,
            Self::Changed { .. } => EventAction::Changed,
        }
    }
}

pub type CompareCatalog<Own> = fn(
    CatalogFamily,
    &CatalogRead<'_, Own>,
    &CatalogRead<'_, Own>,
) -> std::result::Result<Vec<CatalogChange>, DerivedContextIssue>;
