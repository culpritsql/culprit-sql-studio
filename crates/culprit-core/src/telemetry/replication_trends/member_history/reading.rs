use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ReplicationMemberReading {
    pub reference: DiagnosticEvidenceRef,
    pub observed_from: String,
    pub observed_until: String,
    pub member: ReplicationMemberIdentity,
    pub counters: ReplicationMemberCounters,
}

impl ReplicationMemberReading {
    pub(super) fn is_valid(&self) -> bool {
        self.reference.is_valid()
            && self.member.valid_for(&self.reference.native_key)
            && self.counters.valid_for(&self.member)
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
    }
    pub(super) fn from_row(source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> Option<Self> {
        let TelemetryRecord::Operational(observation) = row.record else { return None };
        let (from, until, member, counters) = match &observation.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::MariadbGalera(point),
            )) => {
                let (node, cluster) = membership::galera_member(source, observation, point)?;
                (
                    point.observed_from.clone(),
                    point.observed_until.clone(),
                    ReplicationMemberIdentity::Galera { node: node.into(), cluster: cluster.into() },
                    ReplicationMemberCounters::Galera {
                        paused_nanoseconds: point.paused_nanoseconds.clone(),
                        certification_failures: point.certification_failures.clone(),
                        applier_aborts: point.applier_aborts.clone(),
                    },
                )
            }
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                crate::facts::MysqlFact::MysqlGroupReplication(point),
            )) => {
                let stats = membership::group_statistics(source, observation, point)?;
                let CollectionTarget::Shared(observer) = &source.target else { return None };
                if observer.native.id != stats.member_id
                    || observer.namespace.qualifiers.get("server_uuid") != Some(&stats.member_id)
                {
                    return None;
                }
                (
                    stats.observed_at.clone(),
                    stats.observed_at.clone(),
                    ReplicationMemberIdentity::MysqlGroup {
                        member: stats.member_id.clone(),
                        group: stats.group_id.clone(),
                        channel: stats.channel.clone(),
                        view: stats.view_id.clone()?,
                    },
                    ReplicationMemberCounters::MysqlGroup { local_rollbacks: stats.local_rollback.clone()? },
                )
            }
            _ => return None,
        };
        let reading =
            Self { reference: row.reference.clone(), observed_from: from, observed_until: until, member, counters };
        reading.is_valid().then_some(reading)
    }

    pub(in crate::telemetry) fn in_capture(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Option<Self> {
        let mut matching = rows.iter().filter_map(|row| Self::from_row(source, row));
        let reading = matching.next()?;
        matching.next().is_none().then_some(reading)
    }
}
