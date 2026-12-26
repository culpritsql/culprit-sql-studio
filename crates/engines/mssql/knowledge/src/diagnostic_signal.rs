//! Native request diagnostics and parallel task evidence for SQL Server.
use crate::request_work::page_waits::MssqlPageTaskWait;
use culprit_check_kit::{
    incident_limit::{IncidentLimit, Trouble, WaitLimit},
    own_signals::{GeneralQuestion, OwnSignal, SignalName},
};
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_model::{ActivityKey, ActivityScopeBasis, NativeIdentity};
use culprit_protocol::activity::{ActivityPoint, CodeIdentity, RequestWork};
use culprit_protocol::blocking::Contended;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::recipes::Trigger;
use culprit_protocol::{ActivityWaitClass, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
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
        /// The text of a request that had no current statement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<CodeIdentity>,
    },
    CompilationAdmission {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        /// The text of a request that had no current statement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<CodeIdentity>,
    },
    WorkerStarvation {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        /// The text of a request that had no current statement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<CodeIdentity>,
    },
    /// An affected native request, not proof that this query caused the service's log-rate limit.
    LogRateGovernance {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        /// The text of a request that had no current statement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<CodeIdentity>,
    },
    PageWait {
        key: ActivityKey,
        statement_identity: Option<NativeIdentity>,
        /// The text of a request that had no current statement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<CodeIdentity>,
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
        let code = point.code.as_ref().map(|code| code.identity.clone());
        let local = point.scope == ActivityScopeBasis::RequestDatabase;
        match class {
            ActivityWaitClass::CompilationAdmission => Some(Self::CompilationAdmission {
                key: key.clone(),
                statement_identity: statement_identity.clone(),
                code,
            }),
            ActivityWaitClass::WorkerQueue if local => {
                Some(Self::WorkerStarvation { key: key.clone(), statement_identity: statement_identity.clone(), code })
            }
            ActivityWaitClass::ExecutionGrant => {
                Some(Self::RequestMemory { key: key.clone(), statement_identity: statement_identity.clone(), code })
            }
            ActivityWaitClass::LogRateGovernance if local => {
                Some(Self::LogRateGovernance { key: key.clone(), statement_identity: statement_identity.clone(), code })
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
                code: point.code.as_ref().map(|code| code.identity.clone()),
                resource: resource.clone(),
            })
    }

    pub fn work(&self) -> RequestWork<'_> {
        match self {
            Self::PageTaskWait { statement_identity, .. } => RequestWork::Statement(statement_identity),
            Self::PageWait { statement_identity, code, .. }
            | Self::RequestMemory { statement_identity, code, .. }
            | Self::LogRateGovernance { statement_identity, code, .. }
            | Self::CompilationAdmission { statement_identity, code, .. }
            | Self::WorkerStarvation { statement_identity, code, .. } => {
                RequestWork::new(statement_identity.as_ref(), code.as_ref())
            }
        }
    }

    pub fn unenrolled_wait_question(&self) -> Option<crate::source_read::MssqlQuestion> {
        match self {
            Self::WorkerStarvation { .. } => {
                crate::source_read::from_observed_wait(culprit_model::waits::WaitClass::Workers, None)
            }
            _ => None,
        }
    }
}

impl OwnSignal for MssqlDiagnosticSignal {
    fn is_valid(&self) -> bool {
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
            Self::PageWait { statement_identity, code, resource, .. } => {
                valid_work(statement_identity.as_ref(), code.as_ref()) && is_page(resource)
            }
            Self::RequestMemory { statement_identity, code, .. }
            | Self::LogRateGovernance { statement_identity, code, .. }
            | Self::CompilationAdmission { statement_identity, code, .. }
            | Self::WorkerStarvation { statement_identity, code, .. } => {
                valid_work(statement_identity.as_ref(), code.as_ref())
            }
        }
    }

    fn activity_key(&self) -> &ActivityKey {
        match self {
            Self::PageWait { key, .. }
            | Self::PageTaskWait { key, .. }
            | Self::RequestMemory { key, .. }
            | Self::LogRateGovernance { key, .. }
            | Self::CompilationAdmission { key, .. }
            | Self::WorkerStarvation { key, .. } => key,
        }
    }

    /// The request already had this trouble when SQL Server named no statement of it, and now it runs one. Then this is
    /// the same incident, not another one.
    fn continues(&self, ongoing: &Self) -> bool {
        let same_trouble = match (self, ongoing) {
            (Self::PageWait { resource, .. }, Self::PageWait { resource: before, .. }) => resource == before,
            _ => std::mem::discriminant(self) == std::mem::discriminant(ongoing),
        };
        let before = ongoing.work();
        same_trouble
            && self.activity_key() == ongoing.activity_key()
            && matches!(before, RequestWork::Code(_))
            && before.goes_on_as(self.work())
    }

    fn general_question(&self) -> GeneralQuestion {
        match self {
            // The poll saw the request. Which task waited for which page comes from the page of tasks.
            Self::PageTaskWait { .. } => GeneralQuestion::AboutItsEvidence,
            _ if self.primary_questions(None).iter().any(Option::is_some) => GeneralQuestion::AboutTheRequest,
            _ => GeneralQuestion::Nothing,
        }
    }

    fn name(&self) -> SignalName {
        match self {
            Self::WorkerStarvation { .. } => {
                SignalName::Own(culprit_model::message!("view.worker_starvation.question"))
            }
            Self::RequestMemory { .. } => SignalName::Kind("memory"),
            Self::CompilationAdmission { .. } => SignalName::Kind("compilation"),
            Self::LogRateGovernance { .. } => SignalName::Kind("log"),
            Self::PageWait { .. } => SignalName::Kind("page"),
            Self::PageTaskWait { .. } => SignalName::Kind("task-page"),
        }
    }
}

impl Trouble for MssqlDiagnosticSignal {
    fn trigger(&self) -> Trigger {
        Trigger::Own(self.asks())
    }

    fn responsible(&self) -> Responsibility {
        match self {
            Self::RequestMemory { .. } => crate::who::MEMORY,
            Self::CompilationAdmission { .. } => crate::who::COMPILING,
            Self::WorkerStarvation { .. } => culprit_check_kit::who::WORKERS,
            Self::LogRateGovernance { .. } => crate::who::LOG_RATE,
            Self::PageWait { .. } | Self::PageTaskWait { .. } => crate::who::PAGE,
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn contended(&self) -> Option<Contended> {
        Some(match self {
            Self::PageWait { resource, .. } => Contended::Resource(resource.clone()),
            // It is about one task, and only a follow-up read shows its page.
            Self::PageTaskWait { .. } => return None,
            Self::RequestMemory { .. } => Contended::Shortage(ActivityWaitClass::ExecutionGrant),
            Self::CompilationAdmission { .. } => Contended::Shortage(ActivityWaitClass::CompilationAdmission),
            Self::WorkerStarvation { .. } => Contended::Shortage(ActivityWaitClass::WorkerQueue),
            Self::LogRateGovernance { .. } => Contended::Shortage(ActivityWaitClass::LogRateGovernance),
        })
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn incident_limit(&self) -> Option<IncidentLimit> {
        match self {
            Self::PageWait { .. }
            | Self::PageTaskWait { .. }
            | Self::RequestMemory { .. }
            | Self::CompilationAdmission { .. }
            | Self::WorkerStarvation { .. }
            | Self::LogRateGovernance { .. } => Some(IncidentLimit::Wait(WaitLimit::WAIT)),
        }
    }

    /// What this request has in common with others in the same trouble.
    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        let page = |resource: &ObservedWaitResource| {
            let awaited = if resource.kind == WaitResourceKind::PageIo { "storage" } else { "memory" };
            Some(Cow::Owned(format!("{awaited} page {}", resource.native.id)))
        };
        match self {
            Self::PageWait { resource, .. } => page(resource),
            Self::PageTaskWait { task, .. } => page(&task.resource),
            // The server doesn't say in a request which pool or which gate it waits for.
            Self::RequestMemory { .. } => Some(Cow::Borrowed("query memory")),
            Self::CompilationAdmission { .. } => Some(Cow::Borrowed("compiling")),
            Self::WorkerStarvation { .. } => Some(Cow::Borrowed("workers")),
            Self::LogRateGovernance { .. } => Some(Cow::Borrowed("log rate")),
        }
    }
}

/// A request has a current statement or only its text, never both.
fn valid_work(statement: Option<&NativeIdentity>, code: Option<&CodeIdentity>) -> bool {
    statement.is_none_or(NativeIdentity::is_valid) && code.is_none_or(|code| statement.is_none() && code.is_valid())
}

fn is_page(resource: &ObservedWaitResource) -> bool {
    resource.is_valid() && matches!(resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo)
}

#[cfg(test)]
mod tests;
