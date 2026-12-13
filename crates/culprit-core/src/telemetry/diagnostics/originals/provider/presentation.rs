use super::{
    CollectionDescription, ProviderIncident, ReplicationIncident, StorageWaitObservation, TelemetryRecord,
    TerminationReason, YsqlStorageWaitEvidence,
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_mysql_knowledge::{
    incidents::{self as mysql_incidents, GaleraFailure, GroupMemberFailure},
    thread_pool,
};
use culprit_protocol::DiagnosticLifecycle;
/// Additional operator guidance warranted by a verified original row.
pub struct OriginalIncidentDetail {
    pub explanation: Message,
    pub investigation: Option<Message>,
}
impl ProviderIncident {
    pub fn recorded_details(&self) -> Vec<Message> {
        match self {
            Self::MysqlDigestRegression { regression } => regression.recorded_details(),
            Self::ReplicationMemberChange { interval } => interval.recorded_details(),
            Self::PostgresReplicationErrors { interval } => interval.conflict_details(),
            _ => Vec::new(),
        }
    }

    pub fn original_detail(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<String> {
        self.describe_original(source, record).map(|detail| detail.explanation.render())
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
                let point = source.timescale_original()?.freshness(row)?;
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

    pub fn title(&self) -> Message {
        match self {
            Self::ThreadPoolGroupStalled { group } => thread_pool::stalled_title(*group),
            Self::SequenceBoundary { sequence, remaining_steps } => {
                culprit_postgres_knowledge::incident_history::sequence_capacity_title(sequence, *remaining_steps)
            }
            Self::AutoIncrementBoundary { column, remaining_steps } => {
                culprit_mysql_knowledge::auto_increment::title(column, *remaining_steps)
            }
            Self::ChecksumFailure { at } => {
                message!("incident.native.checksum", at = MessageValue::Timestamp(at.clone()))
            }
            Self::ArchiveFailure { at, wal } => {
                message!("incident.native.archive", at = MessageValue::Timestamp(at.clone()), wal = wal)
            }
            Self::Replication { problem } => problem.title(),
            Self::ReplicationPressure { trigger } => {
                trigger.gauge.change(&trigger.subject, trigger.baseline.value.get(), trigger.confirmation.value.get())
            }
            Self::PostgresCleanupHorizon { pin } => pin.title(),
            Self::InnodbWaits { interval } => interval.title(),
            Self::MysqlDigestRegression { regression } => regression.title(),
            Self::InnodbPurgeBacklog { crossing } => crossing.title(),
            Self::ConnectionRefusals { interval } => interval.title(),
            Self::ReplicationMemberChange { interval } => interval.title(),
            Self::PostgresReplicationErrors { interval } => interval.title(),
            Self::YsqlStorageWait { request } => request.title(),
            Self::TserverMemoryLimit { node } => message!("incident.native.tserver.limit", node = node),
            Self::YsqlTermination { node, reason, ended_at } => match reason {
                TerminationReason::TempFileLimit => {
                    message!("incident.native.ysql.temp", node = node, at = MessageValue::Timestamp(ended_at.clone()))
                }
                TerminationReason::Sigkill => {
                    message!("incident.native.ysql.kill", node = node, at = MessageValue::Timestamp(ended_at.clone()))
                }
                TerminationReason::Sigsegv => {
                    message!("incident.native.ysql.crash", node = node, at = MessageValue::Timestamp(ended_at.clone()))
                }
                TerminationReason::Other => {
                    message!("incident.native.ysql.other", node = node, at = MessageValue::Timestamp(ended_at.clone()))
                }
            },
            Self::GaleraNonPrimary => GaleraFailure::NonPrimary.title(),
            Self::GaleraDisconnected => GaleraFailure::Disconnected.title(),
            Self::GroupMemberUnreachable { member } => GroupMemberFailure::Unreachable.title(member),
            Self::AgentJobFailed { job, run } => message!("incident.native.agent.failure", job = job, run = run),
            Self::TimescaleMaterializationLate { view, max_lag_minutes } => message!(
                "incident.timescale.freshness.title",
                schema = &view.schema,
                view = &view.name,
                minutes = MessageValue::Digits(max_lag_minutes.to_string())
            ),
            Self::TimescaleJobFailed { job, finished_at, sql_state, .. } => match sql_state {
                Some(code) => {
                    message!(
                        "incident.native.timescale.failure_code",
                        job = job,
                        at = MessageValue::Timestamp(finished_at.clone()),
                        code = code
                    )
                }
                None => message!(
                    "incident.native.timescale.failure",
                    job = job,
                    at = MessageValue::Timestamp(finished_at.clone())
                ),
            },
            Self::GroupMemberError { member } => GroupMemberFailure::Error.title(member),
        }
    }
    pub fn next_step(&self, lifecycle: DiagnosticLifecycle) -> Message {
        if lifecycle == DiagnosticLifecycle::Resolved { self.verification() } else { self.guidance() }
    }
    pub fn guidance(&self) -> Message {
        match self {
            Self::ThreadPoolGroupStalled { .. } => thread_pool::stalled_guidance(),
            Self::SequenceBoundary { .. } | Self::AutoIncrementBoundary { .. } => {
                message!("incident.native.sequence.next")
            }
            Self::ChecksumFailure { .. } => message!("incident.native.checksum.next"),
            Self::ArchiveFailure { .. } => message!("incident.native.archive.next"),
            Self::PostgresCleanupHorizon { pin } => pin.guidance(),
            Self::InnodbWaits { interval } => interval.wait.guidance(),
            Self::MysqlDigestRegression { regression } => regression.guidance(),
            Self::InnodbPurgeBacklog { crossing } => crossing.guidance(),
            Self::ConnectionRefusals { interval } => interval.guidance(),
            Self::ReplicationMemberChange { interval } => interval.guidance(),
            Self::PostgresReplicationErrors { interval } => interval.guidance(),
            Self::Replication { problem } => problem.guidance(),
            Self::ReplicationPressure { trigger } => trigger.gauge.verification(),
            Self::YsqlStorageWait { .. } => message!("incident.ysql.storage.action"),
            Self::TserverMemoryLimit { .. } => message!("incident.native.tserver.next"),
            Self::YsqlTermination { reason: TerminationReason::TempFileLimit, .. } => {
                message!("incident.native.ysql.temp.next")
            }
            Self::YsqlTermination { reason: TerminationReason::Sigsegv, .. } => {
                message!("incident.native.ysql.crash.next")
            }
            Self::YsqlTermination { .. } => message!("incident.native.ysql.kill.next"),
            Self::GaleraNonPrimary | Self::GaleraDisconnected => GaleraFailure::guidance(),
            Self::GroupMemberUnreachable { .. } => GroupMemberFailure::Unreachable.guidance(),
            Self::AgentJobFailed { .. } => message!("incident.native.agent.next"),
            Self::TimescaleMaterializationLate { .. } => message!("incident.timescale.freshness.action"),
            Self::TimescaleJobFailed { .. } => message!("incident.native.timescale.next"),
            Self::GroupMemberError { .. } => GroupMemberFailure::Error.guidance(),
        }
    }
    pub fn verification(&self) -> Message {
        match self {
            Self::ThreadPoolGroupStalled { .. } => thread_pool::stalled_verification(),
            Self::SequenceBoundary { .. } | Self::AutoIncrementBoundary { .. } => {
                message!("incident.native.sequence.verify")
            }
            Self::ReplicationPressure { trigger } => trigger.gauge.verification(),
            Self::Replication { problem: ReplicationIncident::ChannelStopped { .. } } => {
                mysql_incidents::channel_failure_verification()
            }
            Self::Replication { problem: ReplicationIncident::MovementSuspended { .. } } => {
                message!("incident.native.ag.verify")
            }
            Self::Replication { problem: ReplicationIncident::SlotLost { .. } } => {
                message!("incident.native.slot.verify")
            }
            Self::ChecksumFailure { .. } => message!("incident.native.checksum.verify"),
            Self::ArchiveFailure { .. } => message!("incident.native.archive.verify"),
            Self::PostgresCleanupHorizon { .. } => message!("incident.pg_cleanup.verify"),
            Self::InnodbWaits { interval } => interval.wait.verification(),
            Self::MysqlDigestRegression { regression } => regression.verification(),
            Self::InnodbPurgeBacklog { crossing } => crossing.verification(),
            Self::ConnectionRefusals { interval } => interval.verification(),
            Self::ReplicationMemberChange { interval } => interval.verification(),
            Self::PostgresReplicationErrors { interval } => interval.guidance(),
            Self::GroupMemberError { .. } | Self::GroupMemberUnreachable { .. } => GroupMemberFailure::verification(),
            Self::GaleraNonPrimary | Self::GaleraDisconnected => GaleraFailure::verification(),
            Self::TimescaleMaterializationLate { .. } => message!("incident.timescale.freshness.verify"),
            Self::AgentJobFailed { .. } | Self::TimescaleJobFailed { .. } => message!("incident.native.job.verify"),
            Self::YsqlStorageWait { .. } => message!("incident.ysql.storage.verify"),
            Self::TserverMemoryLimit { .. } => message!("incident.native.tserver.verify"),
            Self::YsqlTermination { .. } => message!("incident.native.ysql.verify"),
        }
    }
}
