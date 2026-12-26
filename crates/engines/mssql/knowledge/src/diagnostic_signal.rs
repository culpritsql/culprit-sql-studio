//! Native request diagnostics and parallel task evidence for SQL Server.
use crate::{
    facts::MssqlFact,
    request_work::page_waits::{MssqlPageTaskWait, report},
};
use culprit_check_kit::{
    incident_limit::{IncidentLimit, Trouble, WaitLimit},
    own_signals::{GeneralQuestion, OwnSignal, OwnWords, SeenInPoll, SeesSignals, SignalName, Unexplained},
};
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity, Result, i18n::Message, key, locate_error, message,
};
use culprit_protocol::activity::{ActivityLock, ActivityPoint, CodeIdentity, NativeSessionDetails};
use culprit_protocol::blocking::Contended;
use culprit_protocol::collector_diagnostics::WholePoll;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::AfterRestart;
use culprit_protocol::diagnostic_scope::DiagnosticScope;
use culprit_protocol::own_focus::SeenByRead;
use culprit_protocol::recipes::Trigger;
use culprit_protocol::{ActivityWaitClass, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use ts_rs::TS;

mod focus;
pub(crate) use focus::BEFORE_CURRENT_WORK;
pub mod original;
mod tasks;
pub(crate) use tasks::TaskPoint;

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
    pub(crate) fn request<S, L>(point: &ActivityPoint<S, L>) -> Option<Self> {
        let class = point.request_wait()?.class?;
        let key = &point.key;
        let statement_identity = &point.statement_identity;
        let code = point.code_without_a_statement().cloned();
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

    pub(crate) fn pages<S, L>(point: &ActivityPoint<S, L>) -> impl Iterator<Item = Self> + '_ {
        point
            .request_wait()
            .into_iter()
            .flat_map(|wait| &wait.identified_resources)
            .filter(|resource| is_page(resource))
            .map(|resource| Self::PageWait {
                key: point.key.clone(),
                statement_identity: point.statement_identity.clone(),
                code: point.code_without_a_statement().cloned(),
                resource: resource.clone(),
            })
    }
}

/// A request can wait for memory or a worker, and for pages besides.
impl<Request, Source, Row, S, L> SeesSignals<ActivityPoint<S, L>> for MssqlFact<Request, Source, Row> {
    type Signal = MssqlDiagnosticSignal;

    fn seen_in(request: &ActivityPoint<S, L>) -> Vec<Self::Signal> {
        MssqlDiagnosticSignal::request(request).into_iter().chain(MssqlDiagnosticSignal::pages(request)).collect()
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

    fn general_question(&self) -> GeneralQuestion {
        match self {
            // The poll saw the request. Which task waited for which page comes from the page of tasks.
            Self::PageTaskWait { .. } => GeneralQuestion::AboutItsEvidence,
            // No poll shows a text, and the other question of these two reads none of whoever has gone on.
            Self::LogRateGovernance { .. } | Self::WorkerStarvation { .. } => GeneralQuestion::AboutThoseInvolved,
            _ => match self
                .primary_questions(None)
                .first()
                .map(|first| crate::focused_recipe::rules(*first).recipe.whole_poll)
            {
                Some(Some(WholePoll::Latest)) => GeneralQuestion::AboutTheRequestAndOthers,
                Some(_) => GeneralQuestion::AboutTheRequest,
                None => GeneralQuestion::Nothing,
            },
        }
    }

    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        self.task_point().map(|point| point.seen_by_read())
    }

    /// A request waits, and no request survives the process.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn after_restart(&self) -> AfterRestart {
        match self {
            Self::PageWait { .. }
            | Self::PageTaskWait { .. }
            | Self::RequestMemory { .. }
            | Self::CompilationAdmission { .. }
            | Self::WorkerStarvation { .. }
            | Self::LogRateGovernance { .. } => AfterRestart::Over,
        }
    }

    fn fits_scope<Source>(&self, scope: &DiagnosticScope<Source>) -> bool {
        self.task_point().is_none_or(|point| point.belongs_to(scope))
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn unanswered<N: NativeSessionDetails, L: ActivityLock, Source>(
        &self,
        case: Unexplained<'_>,
        seen: Option<SeenInPoll<'_, N, L, Source>>,
    ) -> Result<OwnWords> {
        let (sentence, action) = match self {
            Self::RequestMemory { .. } => {
                (key!("incident.unanswered.mssql.memory"), message!("incident.unanswered.mssql.action.memory"))
            }
            Self::CompilationAdmission { .. } => (
                key!("incident.unanswered.mssql.compilation"),
                message!("incident.unanswered.mssql.action.compilation"),
            ),
            Self::WorkerStarvation { .. } => {
                (key!("incident.unanswered.mssql.worker"), message!("incident.unanswered.mssql.action.worker"))
            }
            Self::LogRateGovernance { .. } => {
                (key!("incident.unanswered.mssql.log_rate"), message!("incident.unanswered.mssql.action.log_rate"))
            }
            Self::PageWait { resource, .. } => {
                let words = report::incident::unexplained(seen, resource, case)?;
                return Ok(OwnWords::Whole(Box::new(words)));
            }
            Self::PageTaskWait { .. } => {
                let task = self.task_point().ok_or_else(|| locate_error!(report::invalid()))?;
                return Ok(OwnWords::Whole(Box::new(task.unanswered(case))));
            }
        };
        Ok(OwnWords::AroundTheWait { waited: seen.and_then(|seen| seen.waited(sentence)), action })
    }

    /// The other questions name it where they were refused.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn missing_right(&self) -> Option<Message> {
        match self {
            Self::PageTaskWait { .. } => self.task_point()?.missing_right(),
            Self::RequestMemory { .. }
            | Self::CompilationAdmission { .. }
            | Self::WorkerStarvation { .. }
            | Self::LogRateGovernance { .. }
            | Self::PageWait { .. } => None,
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
        Trigger::Own(self.own_trigger())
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
