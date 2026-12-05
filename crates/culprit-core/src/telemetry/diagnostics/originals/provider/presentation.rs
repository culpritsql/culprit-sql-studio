use super::*;
/// Additional operator guidance warranted by a verified original row.
pub struct OriginalIncidentDetail {
    pub explanation: String,
    pub investigation: Option<String>,
}
impl ProviderIncident {
    pub fn recorded_details(&self) -> Vec<String> {
        match self {
            Self::MysqlDigestRegression { regression } => regression.recorded_details(),
            Self::ReplicationMemberChange { interval } => interval.recorded_details(),
            Self::PostgresReplicationErrors { interval } => interval.conflict_details(),
            _ => Vec::new(),
        }
    }

    pub fn original_detail(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<String> {
        self.describe_original(source, record).map(|detail| detail.explanation)
    }

    pub fn describe_original(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<OriginalIncidentDetail> {
        if let Some(verdict) = self.original_verdict(source, record) {
            return verdict.for_incident(self);
        }
        let TelemetryRecord::Operational(row) = record else { return None };
        let explanation = match self {
            Self::YsqlStorageWait { request } => {
                let evidence = YsqlStorageWaitEvidence::from_original(source, row)?;
                (&evidence.request == request.as_ref()).then(|| evidence.explanation())
            }
            Self::TimescaleMaterializationLate { view, max_lag_minutes } => {
                let point = TimescaleContinuousAggregate::from_freshness_record(source, row)?;
                if &point.view != view
                    || point.objective()?.max_lag_minutes != *max_lag_minutes
                    || !point.behind_objective()?
                {
                    return None;
                }
                point.freshness_description()
            }
            _ => None,
        }?;
        Some(OriginalIncidentDetail { explanation, investigation: None })
    }

    pub fn title(&self) -> String {
        match self {
            Self::ThreadPoolGroupStalled { group } => {
                crate::t!("incident.mariadb.thread_pool.stalled", group = group.to_string())
            }
            Self::SequenceBoundary { sequence, remaining_steps } => {
                culprit_postgres_knowledge::incident_history::sequence_capacity_title(sequence, *remaining_steps)
            }
            Self::AutoIncrementBoundary { column, remaining_steps } => {
                mysql::auto_increment_capacity_title(column, *remaining_steps)
            }
            Self::ChecksumFailure { at } => crate::t!("incident.native.checksum", at = at),
            Self::ArchiveFailure { at, wal } => crate::t!("incident.native.archive", at = at, wal = wal),
            Self::Replication { problem } => problem.title(),
            Self::ReplicationPressure { trigger } => trigger.title(),
            Self::PostgresCleanupHorizon { pin } => pin.title(),
            Self::InnodbWaits { interval } => interval.title(),
            Self::MysqlDigestRegression { regression } => regression.title(),
            Self::InnodbPurgeBacklog { crossing } => crossing.title(),
            Self::ConnectionRefusals { interval } => interval.title(),
            Self::ReplicationMemberChange { interval } => interval.title(),
            Self::PostgresReplicationErrors { interval } => interval.title(),
            Self::YsqlStorageWait { request } => request.title(),
            Self::TserverMemoryLimit { node } => crate::t!("incident.native.tserver.limit", node = node),
            Self::YsqlTermination { node, reason, ended_at } => match reason {
                TerminationReason::TempFileLimit => crate::t!("incident.native.ysql.temp", node = node, at = ended_at),
                TerminationReason::Sigkill => crate::t!("incident.native.ysql.kill", node = node, at = ended_at),
                TerminationReason::Sigsegv => crate::t!("incident.native.ysql.crash", node = node, at = ended_at),
                TerminationReason::Other => crate::t!("incident.native.ysql.other", node = node, at = ended_at),
            },
            Self::GaleraNonPrimary => crate::t!("incident.native.galera.non_primary"),
            Self::GaleraDisconnected => crate::t!("incident.native.galera.disconnected"),
            Self::GroupMemberUnreachable { member } => crate::t!("incident.native.group.unreachable", member = member),
            Self::AgentJobFailed { job, run } => crate::t!("incident.native.agent.failure", job = job, run = run),
            Self::TimescaleMaterializationLate { view, max_lag_minutes } => crate::t!(
                "incident.timescale.freshness.title",
                schema = &view.schema,
                view = &view.name,
                minutes = crate::format::digits(max_lag_minutes.to_string())
            ),
            Self::TimescaleJobFailed { job, finished_at, sql_state, .. } => match sql_state {
                Some(code) => {
                    crate::t!("incident.native.timescale.failure_code", job = job, at = finished_at, code = code)
                }
                None => crate::t!("incident.native.timescale.failure", job = job, at = finished_at),
            },
            Self::GroupMemberError { member } => crate::t!("incident.native.group.error", member = member),
        }
    }
    pub fn next_step(&self, lifecycle: DiagnosticLifecycle) -> String {
        if lifecycle == DiagnosticLifecycle::Resolved { self.verification() } else { self.guidance() }
    }
    pub fn guidance(&self) -> String {
        match self {
            Self::ThreadPoolGroupStalled { .. } => crate::t!("incident.mariadb.thread_pool.action"),
            Self::SequenceBoundary { .. } | Self::AutoIncrementBoundary { .. } => {
                crate::t!("incident.native.sequence.next")
            }
            Self::ChecksumFailure { .. } => crate::t!("incident.native.checksum.next"),
            Self::ArchiveFailure { .. } => crate::t!("incident.native.archive.next"),
            Self::PostgresCleanupHorizon { pin } => pin.guidance(),
            Self::InnodbWaits { interval } => interval.wait.guidance(),
            Self::MysqlDigestRegression { .. } => crate::t!("incident.mysql.digest.action"),
            Self::InnodbPurgeBacklog { .. } => crate::t!("incident.innodb.purge.action"),
            Self::ConnectionRefusals { .. } => crate::t!("incident.mysql.connection_refusals.action"),
            Self::ReplicationMemberChange { interval } => interval.guidance(),
            Self::PostgresReplicationErrors { interval } => interval.guidance(),
            Self::Replication { problem } => problem.guidance(),
            Self::ReplicationPressure { trigger } => trigger.gauge.verification().render(),
            Self::YsqlStorageWait { .. } => crate::t!("incident.ysql.storage.action"),
            Self::TserverMemoryLimit { .. } => crate::t!("incident.native.tserver.next"),
            Self::YsqlTermination { reason: TerminationReason::TempFileLimit, .. } => {
                crate::t!("incident.native.ysql.temp.next")
            }
            Self::YsqlTermination { reason: TerminationReason::Sigsegv, .. } => {
                crate::t!("incident.native.ysql.crash.next")
            }
            Self::YsqlTermination { .. } => crate::t!("incident.native.ysql.kill.next"),
            Self::GaleraNonPrimary | Self::GaleraDisconnected => crate::t!("incident.native.galera.next"),
            Self::GroupMemberUnreachable { .. } => crate::t!("incident.native.group.reachability"),
            Self::AgentJobFailed { .. } => crate::t!("incident.native.agent.next"),
            Self::TimescaleMaterializationLate { .. } => crate::t!("incident.timescale.freshness.action"),
            Self::TimescaleJobFailed { .. } => crate::t!("incident.native.timescale.next"),
            Self::GroupMemberError { .. } => crate::t!("incident.native.group.next"),
        }
    }
    pub fn verification(&self) -> String {
        match self {
            Self::ThreadPoolGroupStalled { .. } => crate::t!("incident.mariadb.thread_pool.verify"),
            Self::SequenceBoundary { .. } | Self::AutoIncrementBoundary { .. } => {
                crate::t!("incident.native.sequence.verify")
            }
            Self::ReplicationPressure { trigger } => trigger.gauge.verification().render(),
            Self::Replication { problem: ReplicationIncident::ChannelStopped { .. } } => {
                crate::t!("incident.native.channel.verify")
            }
            Self::Replication { problem: ReplicationIncident::MovementSuspended { .. } } => {
                crate::t!("incident.native.ag.verify")
            }
            Self::Replication { problem: ReplicationIncident::SlotLost { .. } } => {
                crate::t!("incident.native.slot.verify")
            }
            Self::ChecksumFailure { .. } => crate::t!("incident.native.checksum.verify"),
            Self::ArchiveFailure { .. } => crate::t!("incident.native.archive.verify"),
            Self::PostgresCleanupHorizon { .. } => crate::t!("incident.pg_cleanup.verify"),
            Self::InnodbWaits { interval } => interval.wait.verification(),
            Self::MysqlDigestRegression { .. } => crate::t!("incident.mysql.digest.verify"),
            Self::InnodbPurgeBacklog { .. } => crate::t!("incident.innodb.purge.verify"),
            Self::ConnectionRefusals { .. } => crate::t!("incident.mysql.connection_refusals.verify"),
            Self::ReplicationMemberChange { interval } => interval.verification(),
            Self::PostgresReplicationErrors { interval } => interval.guidance(),
            Self::GroupMemberError { .. } | Self::GroupMemberUnreachable { .. } => {
                crate::t!("incident.native.group.verify")
            }
            Self::GaleraNonPrimary | Self::GaleraDisconnected => crate::t!("incident.native.galera.verify"),
            Self::TimescaleMaterializationLate { .. } => crate::t!("incident.timescale.freshness.verify"),
            Self::AgentJobFailed { .. } | Self::TimescaleJobFailed { .. } => crate::t!("incident.native.job.verify"),
            Self::YsqlStorageWait { .. } => crate::t!("incident.ysql.storage.verify"),
            Self::TserverMemoryLimit { .. } => crate::t!("incident.native.tserver.verify"),
            Self::YsqlTermination { .. } => crate::t!("incident.native.ysql.verify"),
        }
    }
}
