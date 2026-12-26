//! Native waiting-task fields are point evidence. No task address or blocking session number supplies a
//! generation, a SQL owner, a continuously held latch or an application-level causal relationship.
use super::*;
use crate::activity::waiting_tasks::MAX_LOCK_WAITERS;
use crate::row::is_address;

/// Why an answer has only what the requests say of themselves, and not all of their parallel tasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadTasks {
    RightMissing,
    /// The more tasks wait for locks, the more processor time SQL Server needs to list the waiting ones.
    ManyLockWaits,
}

impl UnreadTasks {
    pub fn stopped(self) -> CollectionStop {
        match self {
            Self::RightMissing => CollectionStop::SourceUnavailable,
            Self::ManyLockWaits => CollectionStop::Pressure,
        }
    }

    pub fn failure(self) -> Option<culprit_model::SourceFailure> {
        match self {
            Self::RightMissing => Some(culprit_model::SourceFailure::missing(crate::rights::SERVER_STATE)),
            Self::ManyLockWaits => None,
        }
    }

    pub fn message(self) -> culprit_model::i18n::Message {
        match self {
            Self::RightMissing => {
                culprit_model::message!("provider.mssql.page_wait_targets.task_visibility_unavailable")
            }
            Self::ManyLockWaits => {
                let most = culprit_model::i18n::MessageValue::Count(MAX_LOCK_WAITERS.into());
                culprit_model::message!("provider.mssql.page_wait_targets.many_lock_waits", most = most)
            }
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlPageTaskWait {
    pub observed_at: String,
    pub session_id: u32,
    pub request_id: u32,
    pub execution_context_id: u32,
    pub task_address: String,
    pub wait_type: String,
    pub wait_duration_ms: Option<Counter>,
    pub resource: ObservedWaitResource,
    pub resource_address: Option<String>,
    pub blocking_task_address: Option<String>,
    /// Preserve negative native sentinels and unknown future values without attaching a current session.
    pub blocking_session_id: Option<i32>,
    pub blocking_execution_context_id: Option<i32>,
}

impl MssqlPageTaskWait {
    pub fn is_valid(&self) -> bool {
        let kind = if self.wait_type.starts_with("PAGELATCH_") {
            WaitResourceKind::MemoryPage
        } else if self.wait_type.starts_with("PAGEIOLATCH_") {
            WaitResourceKind::PageIo
        } else {
            return false;
        };
        canonical_time(&self.observed_at).is_ok()
            && self.session_id > 0
            && self.session_id <= i16::MAX as u32
            && self.request_id <= i32::MAX as u32
            && self.execution_context_id <= i32::MAX as u32
            && is_address(&self.task_address)
            && self.task_address.bytes().any(|byte| byte != b'0')
            && self.wait_type.len() <= 60
            && crate::row::fits_bigint(self.wait_duration_ms)
            && self.resource.is_valid()
            && self.resource.kind == kind
            && self.resource.native.qualifiers.get("source").map(String::as_str)
                == Some("sys.dm_os_waiting_tasks.resource_description")
            && [&self.resource_address, &self.blocking_task_address]
                .into_iter()
                .flatten()
                .all(|value| is_address(value))
            && self.blocking_session_id.is_none_or(|value| i16::try_from(value).is_ok())
    }

    pub fn matches_activity_key(&self, key: &ActivityKey) -> bool {
        key.session.id.parse::<u32>().ok() == Some(self.session_id)
            && key.request.as_ref().and_then(|key| key.id.parse::<u32>().ok()) == Some(self.request_id)
    }
}
