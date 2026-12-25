//! Native request diagnostics and parallel task evidence for SQL Server.
use crate::request_work::page_waits::MssqlPageTaskWait;
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_model::{ActivityKey, ActivityScopeBasis, NativeIdentity};
use culprit_protocol::activity::ActivityPoint;
use culprit_protocol::{ActivityWaitClass, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod focus;
pub use focus::BEFORE_CURRENT_WORK;
pub mod original;
mod tasks;
pub use tasks::TaskPoint;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlDiagnosticSignal {
    RequestMemory {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    CompilationAdmission {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    WorkerStarvation {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    /// An affected native request, not proof that this query caused the service's log-rate limit.
    LogRateGovernance {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
    },
    PageWait {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        resource: ObservedWaitResource,
    },
    /// One actual retained parallel-task wait. Its page receipt, not a reused task address, identifies the point.
    PageTaskWait {
        key: ActivityKey,
        statement_identity: NativeIdentity,
        parent: Box<DiagnosticEvidenceRef>,
        page: Box<DiagnosticEvidenceRef>,
        task: Box<MssqlPageTaskWait>,
        database_writable: bool,
    },
}

impl MssqlDiagnosticSignal {
    pub fn request<S, L>(point: &ActivityPoint<S, L>) -> Option<Self> {
        let class = point.request_wait()?.class?;
        let key = &point.key;
        let statement_identity = &point.statement_identity;
        let local = point.scope == ActivityScopeBasis::RequestDatabase;
        match class {
            ActivityWaitClass::CompilationAdmission => {
                Some(Self::CompilationAdmission { key: key.clone(), statement_identity: statement_identity.clone() })
            }
            ActivityWaitClass::WorkerQueue if local => {
                Some(Self::WorkerStarvation { key: key.clone(), statement_identity: statement_identity.clone() })
            }
            ActivityWaitClass::ExecutionGrant => {
                Some(Self::RequestMemory { key: key.clone(), statement_identity: statement_identity.clone() })
            }
            ActivityWaitClass::LogRateGovernance if local => {
                Some(Self::LogRateGovernance { key: key.clone(), statement_identity: statement_identity.clone() })
            }
            _ => None,
        }
    }

    pub fn pages<S, L>(point: &ActivityPoint<S, L>) -> impl Iterator<Item = Self> + '_ {
        point
            .request_wait()
            .into_iter()
            .flat_map(|wait| &wait.identified_resources)
            .filter(|resource| is_page(resource))
            .map(|resource| Self::PageWait {
                key: point.key.clone(),
                statement_identity: point.statement_identity.clone(),
                resource: resource.clone(),
            })
    }

    pub fn accepts_participant_recovery(&self) -> bool {
        matches!(self, Self::PageWait { .. })
    }

    pub fn unenrolled_wait_question(&self) -> Option<crate::source_read::MssqlQuestion> {
        match self {
            Self::WorkerStarvation { .. } => {
                crate::source_read::from_observed_wait(culprit_model::waits::WaitClass::Workers, None)
            }
            _ => None,
        }
    }

    pub fn activity_key(&self) -> &ActivityKey {
        match self {
            Self::PageWait { key, .. }
            | Self::PageTaskWait { key, .. }
            | Self::RequestMemory { key, .. }
            | Self::LogRateGovernance { key, .. }
            | Self::CompilationAdmission { key, .. }
            | Self::WorkerStarvation { key, .. } => key,
        }
    }

    pub fn history_question(&self) -> Result<culprit_model::i18n::Message, &'static str> {
        match self {
            Self::WorkerStarvation { .. } => Ok(culprit_model::message!("view.worker_starvation.question")),
            Self::RequestMemory { .. } => Err("memory"),
            Self::CompilationAdmission { .. } => Err("compilation"),
            Self::LogRateGovernance { .. } => Err("log"),
            Self::PageWait { .. } => Err("page"),
            Self::PageTaskWait { .. } => Err("task-page"),
        }
    }

    pub fn is_valid(&self) -> bool {
        let key = self.activity_key();
        if !key.is_valid() || key.request.is_none() {
            return false;
        }
        match self {
            Self::PageTaskWait { statement_identity, parent, page, task, .. } => {
                statement_identity.is_valid()
                    && parent.is_valid()
                    && page.is_valid()
                    && matches!(&parent.native_key, NativeRecordIdentity::Activity(original) if original == key)
                    && page.stream == TelemetryStream::OperationalSamples
                    && crate::request_work::page_waits::matches_page_receipt(
                        parent,
                        page,
                        key,
                        &task.resource,
                        Some(task),
                    )
                    && task.is_valid()
                    && task.resource.kind == WaitResourceKind::MemoryPage
                    && task.matches_activity_key(key)
            }
            Self::PageWait { statement_identity, resource, .. } => {
                statement_identity.as_ref().is_none_or(NativeIdentity::is_valid) && is_page(resource)
            }
            Self::RequestMemory { statement_identity, .. }
            | Self::LogRateGovernance { statement_identity, .. }
            | Self::CompilationAdmission { statement_identity, .. }
            | Self::WorkerStarvation { statement_identity, .. } => {
                statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
            }
        }
    }
}

fn is_page(resource: &ObservedWaitResource) -> bool {
    resource.is_valid() && matches!(resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo)
}

#[cfg(test)]
mod tests;
