//! A completed replication read preserves native facts, source visibility and the authority of its clocks.
#[cfg(test)]
export_bindings!(ReplicationReadContext, ReplicationSnapshot,);

use super::{
    CollectionDescription, Deserialize, Error, ReplicationObservation, Result, Serialize, SnapshotDataset,
    SourceObservation, TS,
};
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_mssql::replication::hyperscale::MssqlReplicationScope;
use culprit_protocol::{NativeReadContext, ObservationReadContext};

/// A held SQL Server topology reader binds its database and replica to the native acquisition clock.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct ReplicationSnapshot {
    pub context: ReplicationReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub observations: Vec<ReplicationObservation>,
}

impl ReplicationSnapshot {
    pub fn from_source(source: &CollectionDescription, observations: Vec<ReplicationObservation>) -> Result<Self> {
        let native = source.observation.snapshot().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if native.dataset != SnapshotDataset::Replication || !source.partition_is_consistent() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let context = Box::new(source.snapshot_read_context()?);
        let context = match source.replication_topology_scope()? {
            Some(scope) => ReplicationReadContext::Hyperscale { context, scope: Box::new(scope.clone()) },
            None => ObservationReadContext::Native { context }.into(),
        };
        let snapshot = Self { context, sources: native.sources.clone(), observations };
        snapshot.is_valid_read(false).then_some(snapshot).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    pub fn is_valid(&self) -> bool {
        self.is_valid_read(true)
    }

    /// Missing warehouse rows preserve original native counts and visibility; they do not establish absence.
    pub fn is_valid_read(&self, read_complete: bool) -> bool {
        self.admitted_read(read_complete).is_some()
    }

    pub(crate) fn admitted_read(
        &self,
        read_complete: bool,
    ) -> Option<culprit_protocol::replication_membership::Membership<'_, ReplicationObservation>> {
        if !self.context.is_valid() {
            return None;
        }
        culprit_protocol::replication_membership::admit(
            &self.sources,
            &self.observations,
            read_complete,
            |source| {
                (!source.complete_scope || self.context.native().is_none_or(|context| context.partition.is_qualified()))
                    && culprit_mssql::replication::samples::topology_coverage_valid(
                        source,
                        self.context.topology_scope().is_some(),
                    )
            },
            |row| {
                let topology_fits =
                    row.fact.owner_sample().filter(|sample| sample.topology_source().is_some()).is_none_or(|sample| {
                        self.context
                            .topology_scope()
                            .zip(self.context.native())
                            .is_some_and(|(scope, context)| sample.matches_topology_read(scope, context))
                    });
                (row.is_valid() && topology_fits).then(|| (row.source.as_str(), row.fact.key()))
            },
        )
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
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(Some(scope))
    }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
