use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use culprit_model::{
    EngineId, EngineOwners, OwnerVisitor, OwnerWalkResult, Result, Roster, UtcInstant,
    coverage::{SourceState, StateSourceCoverage},
    ids::SourceId,
    parse_utc_instant,
    time::{SourceContinuity, TelemetryInterval},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition, invalid_page, valid_key};

pub const MAX_CURSOR_BYTES: usize = 16 * 1024;
pub(crate) const MAX_SNAPSHOT_SOURCES: usize = 128;

/// The concrete data carried by one owner declaration.
pub trait EngineTypes: 'static {
    type Row;
    type Scope;
    type Target;
    type Dataset;
}

pub type CapturedRead<E> = CapturedReadFields<<E as EngineTypes>::Row, <E as EngineTypes>::Scope>;
pub type CollectionDescription<E> = CollectionDescriptionFields<<E as EngineTypes>::Scope>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct Sample<Row> {
    pub source: SourceId,
    pub key: String,
    pub observed_at: UtcInstant,
    pub row: Row,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(rename = "CapturedRead", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, owner = Self::owner, validate = Self::check_structure)]
pub struct CapturedReadFields<Row, Scope> {
    pub description: CollectionDescriptionFields<Scope>,
    pub rows: Vec<Sample<Row>>,
    pub read_complete: bool,
}

impl<Row, Scope> CapturedReadFields<Row, Scope> {
    /// Check portable framing without reading a native row or scope.
    pub fn validate(&self) -> Result<()> {
        self.description.validate()?;
        if self.rows.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let observation = &self.description.observation;
        let (from, until) = observation.bounds()?;
        let mut keys = BTreeSet::new();
        let mut counts = BTreeMap::new();
        for row in &self.rows {
            let at = parse_utc_instant(row.observed_at.as_str())
                .map_err(|_| culprit_model::locate_error!(invalid_page()))?;
            let in_bounds = from <= at
                && match observation {
                    ObservationFrame::Snapshot { .. } => at <= until,
                    ObservationFrame::History { .. } => at < until,
                };
            let source = row.source.as_str();
            if !in_bounds || !valid_key(source) || !valid_key(&row.key) || !keys.insert((source, row.key.as_str())) {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
            *counts.entry(source).or_insert(0_u32) += 1;
        }
        let matches_sources = match observation {
            ObservationFrame::Snapshot { sources, .. } => {
                let matches = sources.iter().all(|source| {
                    let count = counts.remove(source.source.as_str()).unwrap_or_default();
                    count <= source.records
                        && (count == 0 || matches!(source.state, SourceState::Collected | SourceState::Partial))
                        && (!self.read_complete || count == source.records)
                });
                matches && counts.is_empty()
            }
            ObservationFrame::History { .. } => counts.keys().all(|source| *source == self.description.source.as_str()),
        };
        if !matches_sources {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }

    fn owner(&self) -> Option<EngineId> {
        Some(self.description.target.engine())
    }
}

impl<Row: EngineOwners<EngineId>, Scope: EngineOwners<EngineId>> CapturedReadFields<Row, Scope> {
    fn check_structure(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        let owner = self.description.target.engine();
        visitor.check_integrity(
            self.validate().is_ok()
                && Row::FIXED_OWNER.is_none_or(|fixed| fixed == owner)
                && Scope::FIXED_OWNER.is_none_or(|fixed| fixed == owner),
        )
    }

    /// Admit only the enclosing owner. A foreign claim cannot select a second native policy.
    pub fn admit_in(&self, roster: &Roster) -> Result<()> {
        let owner = self.description.target.engine();
        let claims = OwnerVisitor::collect(self).map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        claims.admit(
            |id| {
                if *id != owner {
                    return Err(culprit_model::locate_error!(invalid_page()));
                }
                roster.require(id).map(drop)
            },
            invalid_page,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(rename = "CollectionDescription", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, owner = Self::owner, validate = Self::check_structure)]
pub struct CollectionDescriptionFields<Scope> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: SourceId,
    pub observation: ObservationFrame,
    pub continuity: SourceContinuity,
    pub scope: Scope,
}

impl<Scope> CollectionDescriptionFields<Scope> {
    pub fn validate(&self) -> Result<()> {
        if !valid_key(self.source.as_str()) || !self.partition.is_valid_for(&self.target) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        self.observation.validate()
    }

    fn owner(&self) -> Option<EngineId> {
        Some(self.target.engine())
    }
}

impl<Scope: EngineOwners<EngineId>> CollectionDescriptionFields<Scope> {
    fn check_structure(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(
            self.validate().is_ok() && Scope::FIXED_OWNER.is_none_or(|fixed| fixed == self.target.engine()),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, validate = Self::check_structure)]
pub enum ObservationFrame {
    Snapshot { observed_from: UtcInstant, observed_until: UtcInstant, records: u32, sources: Vec<StateSourceCoverage> },
    History { interval: TelemetryInterval },
}

impl ObservationFrame {
    fn bounds(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        let (from, until) = match self {
            Self::Snapshot { observed_from, observed_until, .. } => (observed_from.as_str(), observed_until.as_str()),
            Self::History { interval } => (interval.from.as_str(), interval.until.as_str()),
        };
        let invalid = |_| culprit_model::locate_error!(invalid_page());
        Ok((parse_utc_instant(from).map_err(invalid)?, parse_utc_instant(until).map_err(invalid)?))
    }

    pub fn validate(&self) -> Result<()> {
        let (from, until) = self.bounds()?;
        let valid = match self {
            Self::Snapshot { records, sources, .. } => {
                from <= until
                    && *records <= CollectionBudget::upper_limits().max_snapshot_rows
                    && crate::snapshot::valid_coverage(*records, sources)
            }
            Self::History { interval } => from < until && valid_key(interval.native_id.as_str()),
        };
        if !valid {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }

    fn check_structure(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_integrity(self.validate().is_ok())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(rename = "CollectionRead", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CollectionReadFields<R, C> {
    Page { records: Vec<R>, next_cursor: Option<C> },
    Stopped(CollectionStop),
}

impl<R, C: AsRef<str>> CollectionReadFields<R, C> {
    /// The operation still charges encoded bytes and compares cursor progress.
    pub fn validate(&self, budget: &CollectionBudget) -> Result<()> {
        budget.validate()?;
        if let Self::Page { records, next_cursor } = self
            && (records.len() > budget.page_rows as usize
                || next_cursor.as_ref().is_some_and(|cursor| {
                    let cursor = cursor.as_ref();
                    cursor.is_empty() || cursor.len() > MAX_CURSOR_BYTES
                }))
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(rename = "SourceCompletion", export_to = "protocol/")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceCompletionFields<Q, S, H> {
    Verified,
    Changed,
    QueryHistory(Box<Q>),
    Snapshot { snapshot: S, header: Option<H> },
}

impl<Q, S, H> SourceCompletionFields<Q, S, H> {
    pub fn plain_snapshot(snapshot: S) -> Self {
        Self::Snapshot { snapshot, header: None }
    }

    pub fn verified_if(unchanged: bool) -> Self {
        if unchanged { Self::Verified } else { Self::Changed }
    }
    pub fn is_verified(&self) -> bool {
        !matches!(self, Self::Changed)
    }
}
