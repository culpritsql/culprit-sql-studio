//! Bind the owning native replication reader to a checked snapshot and its recorded row.
use super::{galera_context, group_replication_context};
use crate::telemetry::{CollectionDescription, SourceObservation};
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MysqlFact},
};
use culprit_mysql_knowledge::replication_trends::{RecordedReplicationMember, ReplicationCaptureScope};
use culprit_protocol::NativeReadContext;

pub(in crate::telemetry) struct ReplicationOriginal<'a> {
    pub context: NativeReadContext,
    pub scope: ReplicationCaptureScope<'a>,
}

impl CollectionDescription {
    pub(in crate::telemetry) fn replication_original(&self) -> Option<ReplicationOriginal<'_>> {
        let SourceObservation::Snapshot { snapshot, header: None, scope: Some(EngineFact::Mysql(fact)) } =
            &self.observation
        else {
            return None;
        };
        let (context, scope) = match fact {
            MysqlFact::GroupReplicationScope { metadata } => {
                (group_replication_context(self).ok()?, ReplicationCaptureScope::Group(metadata))
            }
            MysqlFact::GaleraScope { metadata } => {
                (galera_context(self).ok()?, ReplicationCaptureScope::Galera(metadata, snapshot.sources.first()?))
            }
            _ => return None,
        };
        Some(ReplicationOriginal { context, scope })
    }
}

impl ReplicationOriginal<'_> {
    pub(in crate::telemetry) fn recorded_member<'a>(
        &self,
        row: &'a Observation,
    ) -> Option<RecordedReplicationMember<'a>> {
        let ObservationBody::Engine(EngineFact::Mysql(fact)) = &row.body else { return None };
        match fact {
            MysqlFact::MysqlGroupReplication(point) => self.scope.group(&self.context, point, &row.source, &row.key),
            MysqlFact::MariadbGalera(point) => self.scope.galera(&self.context, point, &row.source, &row.key),
            _ => None,
        }
    }
}
