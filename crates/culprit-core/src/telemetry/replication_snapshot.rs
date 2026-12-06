//! A completed replication read preserves native facts, source visibility and the authority of its clocks.
use super::{
    CollectionBudget, CollectionDescription, CollectionStop, Deserialize, Error, MssqlReplicationScope,
    NativeReadContext, ObservationReadContext, ReplicationObservation, Result, Serialize, SnapshotDataset,
    SourceObservation, StateSourceCoverage, TS,
};
use culprit_mssql::replication::samples::is_topology_source;
use std::collections::BTreeMap;

pub const MAX_REPLICATION_OBSERVATIONS: usize = CollectionBudget::upper_limits().max_snapshot_rows as usize;

/// A held SQL Server topology reader binds its database and replica to the native acquisition clock.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
pub enum ReplicationReadContext {
    Observation { context: ObservationReadContext },
    Hyperscale { context: Box<NativeReadContext>, scope: Box<MssqlReplicationScope> },
}

impl From<ObservationReadContext> for ReplicationReadContext {
    fn from(context: ObservationReadContext) -> Self {
        Self::Observation { context }
    }
}

impl ReplicationReadContext {
    pub fn native(&self) -> Option<&NativeReadContext> {
        match self {
            Self::Observation { context } => context.native(),
            Self::Hyperscale { context, .. } => Some(context),
        }
    }

    pub fn bounds(&self) -> (&str, &str) {
        match self {
            Self::Observation { context } => context.bounds(),
            Self::Hyperscale { context, .. } => (&context.observed_from, &context.observed_until),
        }
    }

    pub fn into_observation(self) -> ObservationReadContext {
        match self {
            Self::Observation { context } => context,
            Self::Hyperscale { context, .. } => ObservationReadContext::Native { context },
        }
    }

    pub fn topology_scope(&self) -> Option<&MssqlReplicationScope> {
        match self {
            Self::Observation { .. } => None,
            Self::Hyperscale { scope, .. } => Some(scope),
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Observation { context } => context.is_valid(),
            Self::Hyperscale { context, scope } => scope.is_valid_for(context),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationSnapshot {
    pub context: ReplicationReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<ReplicationObservation>,
}

impl ReplicationSnapshot {
    pub fn from_source(source: &CollectionDescription, observations: Vec<ReplicationObservation>) -> Result<Self> {
        let native = source.observation.snapshot().ok_or_else(|| crate::locate_error!(invalid()))?;
        if native.dataset != SnapshotDataset::Replication || !source.partition_is_consistent() {
            return Err(crate::locate_error!(invalid()));
        }
        let context = Box::new(source.snapshot_read_context()?);
        let context = match source.replication_topology_scope()? {
            Some(scope) => ReplicationReadContext::Hyperscale { context, scope: Box::new(scope.clone()) },
            None => ObservationReadContext::Native { context }.into(),
        };
        let snapshot = Self { context, sources: native.sources.clone(), observations };
        snapshot.is_valid_read(false).then_some(snapshot).ok_or_else(|| crate::locate_error!(invalid()))
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    /// Missing warehouse rows preserve original native counts and visibility; they do not establish absence.
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        if !self.context.is_valid()
            || self.sources.is_empty()
            || self.sources.len() > 128
            || self.observations.len() > MAX_REPLICATION_OBSERVATIONS
        {
            return false;
        }
        let mut sources = BTreeMap::new();
        let mut declared = 0u64;
        for source in &self.sources {
            if !source.is_valid() || sources.insert(source.source.as_str(), (source, 0usize)).is_some() {
                return false;
            }
            if self.context.native().is_some_and(|context| !context.partition.is_qualified()) && source.complete_scope {
                return false;
            }
            if is_topology_source(&source.source)
                && (source.complete_scope || (source.records > 0 && self.context.topology_scope().is_none()))
            {
                return false;
            }
            declared += u64::from(source.records);
        }
        if declared > MAX_REPLICATION_OBSERVATIONS as u64 {
            return false;
        }
        let mut keys = std::collections::BTreeSet::new();
        for row in &self.observations {
            let Some((source, observed)) = sources.get_mut(row.source.as_str()) else { return false };
            if !row.is_valid()
                || !matches!(source.state, crate::SourceState::Collected | crate::SourceState::Partial)
                || !keys.insert((&row.source, row.fact.key()))
            {
                return false;
            }
            if let Some(sample) = row.fact.owner_sample().filter(|sample| sample.topology_source().is_some())
                && !self
                    .context
                    .topology_scope()
                    .zip(self.context.native())
                    .is_some_and(|(scope, context)| sample.matches_topology_read(scope, context))
            {
                return false;
            }
            *observed += 1;
        }
        sources.values().all(|(source, observed)| {
            *observed <= source.records as usize && (!read_complete || *observed == source.records as usize)
        })
    }
}

/// Validate the specialized header without reconstructing authority from any body or recursive source lookup.
impl CollectionDescription {
    pub(crate) fn replication_topology_scope(&self) -> Result<Option<&MssqlReplicationScope>> {
        let SourceObservation::Snapshot { snapshot, header: None, scope: Some(fact) } = &self.observation else {
            return Ok(None);
        };
        let Some((scope, database_writable)) = fact.replication_topology_header() else { return Ok(None) };
        let context = NativeReadContext {
            target: self.target.clone(),
            partition: self.partition.clone(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: Some(database_writable),
        };
        if snapshot.dataset != SnapshotDataset::Replication
            || !snapshot.is_valid()
            || !scope.validates_original(&context, &snapshot.sources)
        {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Some(scope))
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
