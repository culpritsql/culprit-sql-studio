//! What a poll of SQL Server shows of a request, or a later read of one of its tasks. Each line names the declaration beside
//! the rule.
use crate::{
    facts::MssqlFact,
    request_work::page_waits::{MssqlPageTaskWait, report},
};
use culprit_check_kit::own_signals::{
    DeclaredSignal, GeneralQuestion, OwnSignal, OwnWords, SeenInPoll, SeenWait, SeesSignals, SignalKind, SignalName,
    Unexplained,
};
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_model::{ActivityKey, NativeIdentity, Result, i18n::Message, locate_error};
use culprit_protocol::activity::{ActivityLock, ActivityPoint, CodeIdentity, NativeSessionDetails};
use culprit_protocol::diagnostic_scope::DiagnosticScope;
use culprit_protocol::own_focus::SeenByRead;
use culprit_protocol::recipes::OwnCase;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod focus;
pub(crate) use focus::BEFORE_CURRENT_WORK;
pub mod original;
mod pages;
pub(crate) use pages::PAGE_TASK_WAIT;
mod shortages;
pub use shortages::{LogWriteLimit, WaitingRequest};
mod tasks;
pub(crate) use tasks::TaskPoint;

/// Declares the signals: the type that is saved, with one line for each kind. A shortage keeps only the request that waits.
macro_rules! signals {
    (
        $(#[$attribute:meta])*
        pub enum $name:ident {
            $($shortage:ident = $shortage_kind:path,)+
        }
        with more than the request {
            $($(#[$said:meta])* $own:ident { $($fields:tt)+ } = $own_kind:path,)+
        }
    ) => {
        $(#[$attribute])*
        pub enum $name {
            $($shortage(#[ts(as = "::culprit_check_kit::declared_incident::Inlined<_>")] WaitingRequest),)+
            $($(#[$said])* $own { $($fields)+ }),+
        }

        impl $name {
            /// What opens a case of each kind, and what the collector asks about it.
            pub const CASES: &'static [OwnCase] = &[
                $((stringify!($shortage), $shortage_kind.reads()),)+
                $((stringify!($own), $own_kind.reads())),+
            ];

            /// The shortage in which this wait is. No wait is in two of them.
            fn shortage(wait: SeenWait, request: impl FnOnce() -> WaitingRequest) -> Option<Self> {
                $(if ($shortage_kind.shown_by)(&wait).is_some() {
                    return Some(Self::$shortage(request()));
                })+
                None
            }

            fn waiting(&self) -> Option<&WaitingRequest> {
                match self {
                    $(Self::$shortage(request))|+ => Some(request),
                    $(Self::$own { .. })|+ => None,
                }
            }
        }

        impl DeclaredSignal for $name {
            fn kind(&self) -> (&'static str, &'static SignalKind<Self>) {
                match self {
                    $(Self::$shortage(_) => (stringify!($shortage), &$shortage_kind),)+
                    $(Self::$own { .. } => (stringify!($own), &$own_kind)),+
                }
            }
        }
    };
}

signals! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum MssqlDiagnosticSignal {
        RequestMemory = shortages::REQUEST_MEMORY,
        CompilationAdmission = shortages::COMPILATION_ADMISSION,
        WorkerStarvation = shortages::WORKER_STARVATION,
    }
    with more than the request {
        LogRateGovernance {
            key: ActivityKey,
            statement_identity: Option<NativeIdentity>,
            /// The text of a request that had no current statement.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            code: Option<CodeIdentity>,
            limit: LogWriteLimit,
        } = shortages::LOG_RATE_GOVERNANCE,
        PageWait {
            key: ActivityKey,
            statement_identity: Option<NativeIdentity>,
            /// The text of a request that had no current statement.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            code: Option<CodeIdentity>,
            resource: ObservedWaitResource,
        } = pages::PAGE_WAIT,
        /// One actual retained parallel-task wait. Its page receipt, not a reused task address, identifies the point.
        PageTaskWait {
            key: ActivityKey,
            statement_identity: NativeIdentity,
            parent: Box<DiagnosticEvidenceRef>,
            page: Box<DiagnosticEvidenceRef>,
            task: Box<MssqlPageTaskWait>,
            /// `None` for a wait that a poll of a whole server saw.
            #[serde(skip_serializing_if = "Option::is_none")]
            #[ts(optional)]
            database_writable: Option<bool>,
        } = pages::PAGE_TASK_WAIT,
    }
}

impl MssqlDiagnosticSignal {
    pub(crate) fn request<S, L>(point: &ActivityPoint<S, L>) -> Option<Self> {
        let wait = point.request_wait()?;
        let seen = SeenWait::Of(wait.class?);
        if (shortages::LOG_RATE_GOVERNANCE.shown_by)(&seen).is_none() {
            return Self::shortage(seen, || WaitingRequest::of(point));
        }
        let WaitingRequest { key, statement_identity, code } = WaitingRequest::of(point);
        let limit = LogWriteLimit::of(wait.native_type.as_deref());
        Some(Self::LogRateGovernance { key, statement_identity, code, limit })
    }

    /// Nobody has said it for a wait for anything else.
    fn log_limit(&self) -> LogWriteLimit {
        if let Self::LogRateGovernance { limit, .. } = self { *limit } else { LogWriteLimit::NotSaid }
    }

    pub(crate) fn pages<S, L>(point: &ActivityPoint<S, L>) -> impl Iterator<Item = Self> + '_ {
        point
            .request_wait()
            .into_iter()
            .flat_map(|wait| &wait.identified_resources)
            .filter(|resource| is_page(resource))
            .map(|resource| {
                let WaitingRequest { key, statement_identity, code } = WaitingRequest::of(point);
                Self::PageWait { key, statement_identity, code, resource: resource.clone() }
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
                    && (pages::PAGE_TASK_WAIT.shown_by)(&SeenWait::For(task.resource.kind)).is_some()
                    && task.matches_activity_key(key)
            }
            Self::PageWait { statement_identity, code, resource, .. } => {
                valid_work(statement_identity.as_ref(), code.as_ref()) && is_page(resource)
            }
            Self::LogRateGovernance { statement_identity, code, .. } => {
                valid_work(statement_identity.as_ref(), code.as_ref())
            }
            _ => self.waiting().is_some_and(WaitingRequest::is_valid),
        }
    }

    fn activity_key(&self) -> &ActivityKey {
        match self {
            Self::PageWait { key, .. } | Self::PageTaskWait { key, .. } | Self::LogRateGovernance { key, .. } => key,
            Self::RequestMemory(request) | Self::CompilationAdmission(request) | Self::WorkerStarvation(request) => {
                &request.key
            }
        }
    }

    fn general_question(&self) -> GeneralQuestion {
        self.kind().1.words.first_question
    }

    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        self.task_point().map(|point| point.seen_by_read())
    }

    fn fits_scope<Source>(&self, scope: &DiagnosticScope<Source>) -> bool {
        self.task_point().is_none_or(|point| point.belongs_to(scope))
    }

    fn unanswered<N: NativeSessionDetails, L: ActivityLock, Source>(
        &self,
        case: Unexplained<'_>,
        seen: Option<SeenInPoll<'_, N, L, Source>>,
    ) -> Result<OwnWords> {
        if let Some(words) = self.kind().1.words.unanswered.words(self, seen) {
            return Ok(words);
        }
        let words = match self {
            Self::PageWait { resource, .. } => report::incident::unexplained(seen, resource, case)?,
            _ => self.task_point().ok_or_else(|| locate_error!(report::invalid()))?.unanswered(case),
        };
        Ok(OwnWords::Whole(Box::new(words)))
    }

    /// The other questions name it where they were refused.
    fn missing_right(&self) -> Option<Message> {
        self.task_point()?.missing_right()
    }

    fn name(&self) -> SignalName {
        (self.kind().1.words.name)()
    }
}

/// A request has a current statement or only its text, never both.
fn valid_work(statement: Option<&NativeIdentity>, code: Option<&CodeIdentity>) -> bool {
    statement.is_none_or(NativeIdentity::is_valid) && code.is_none_or(|code| statement.is_none() && code.is_valid())
}

fn is_page(resource: &ObservedWaitResource) -> bool {
    resource.is_valid() && (pages::PAGE_WAIT.shown_by)(&SeenWait::For(resource.kind)).is_some()
}

#[cfg(test)]
mod tests;
