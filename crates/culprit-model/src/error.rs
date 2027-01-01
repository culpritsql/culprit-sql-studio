mod classification;
mod ending;
mod locator;
mod pressure;
mod refusal;
mod refused_answer;
mod stopped_read;
mod unplaced_answer;

use crate::i18n::Message;
pub use classification::{DatabaseCode, DatabaseFailure, FailureClass, HttpFailure, IoFailure, StorageCode};
#[doc(hidden)]
pub use locator::RuleLocator;
pub use locator::{ErrorPlace, NamedRule};
pub use pressure::PressureReading;
pub use refusal::{ASKED_AGAIN_AFTER, DeclaredRight, Held, SourceRefusal, SwitchOn};
pub use refused_answer::{ExpectedValue, FoundValue, RefusedAnswer};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
pub use stopped_read::{ReadInterval, ReadStep, StepTime, StoppedRead, StoppedStatement, TimeLimit};
use ts_rs::TS;
pub use unplaced_answer::UnplacedAnswer;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum ErrorCode {
    InvalidInput,
    NotFound,
    ConnectionFailed,
    AuthFailed,
    PermissionDenied,
    Timeout,
    Unsupported,
    QueryFailed,
    Internal,
    /// The statement changes data on a production connection: ask the person, then retry with confirmation.
    ConfirmationRequired,
}

/// Facts a caller can act on independently of a localized error message or hint.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum ErrorDetail {
    Statement(crate::error_detail::StatementProblem),
    ActualPlanStatisticsUnavailable,
    ActualPlanExecutionPopulationUnverified,
    ActualPlanIdentityUnverified,
    ConnectionSecurity,
    /// The workspace journal was already owned before a native read could start.
    SourceAdmissionBusy,
    SessionActionChanged,
    /// No saved connection of this name is there for the caller. Whether another one had it before isn't said.
    ConnectionNotFound,
    /// The list of saved connections can't be read, whatever name was asked for.
    ConnectionStoreUnreadable,
    /// This program was built without the engine that the data belongs to. Nothing is wrong with the data.
    EngineMissing,
    CollectionStopped(crate::error_detail::CollectionStop),
    Outbox(crate::error_detail::OutboxProblem),
    Delivery(crate::error_detail::DeliveryProblem),
}

/// Safe diagnostic fields that a caller can explicitly expose on operator surfaces.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct ErrorDiagnostic {
    #[serde(default, deserialize_with = "locator::deserialize_reported", skip_serializing_if = "Option::is_none")]
    #[ts(type = "string", optional)]
    locator: Option<RuleLocator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub class: Option<FailureClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pressure: Option<PressureReading>,
    /// Where the read was, when the diagnostic is about one that ended early.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub stopped_read: Option<StoppedRead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub refusal: Option<SourceRefusal>,
}

impl ErrorDiagnostic {
    /// The server answered that it doesn't have what the read asks for, as long as it is what it is now.
    pub fn is_not_offered(&self) -> bool {
        matches!(self.refusal, Some(SourceRefusal::NotOffered { .. } | SourceRefusal::OnlyOnPrimary { .. }))
    }

    /// What an administrator has to set up before this read has anything to do. Only a refusal that says so itself counts: a
    /// right that is missing for any other read is a fault.
    pub fn not_set_up(&self) -> Option<&SourceRefusal> {
        self.refusal.as_ref().filter(|refusal| matches!(refusal, SourceRefusal::NotSetUp { .. }))
    }

    /// Only a stable, code-owned locator can originate a saved quarantine rule.
    pub fn code_rule(&self) -> Option<NamedRule> {
        self.locator.as_ref().and_then(RuleLocator::code_rule)
    }

    pub fn locator(&self) -> Option<ErrorPlace<'_>> {
        self.locator.as_ref().map(ErrorPlace)
    }

    /// Only a test may ask whether an error comes from one certain place.
    #[cfg(any(test, feature = "test-support"))]
    pub fn locator_in_test(&self) -> Option<&str> {
        self.locator.as_ref().map(RuleLocator::as_str)
    }

    pub fn native_code(&self) -> Option<DatabaseCode> {
        match self.class? {
            FailureClass::Database { code, .. } => code,
            _ => None,
        }
    }
}

/// Attach a rule locator at the failure site, with an optional code-owned rule name.
#[macro_export]
macro_rules! locate_error {
    ($error:expr $(,)?) => {
        $crate::Error::with_locator(
            $error,
            const {
                $crate::error::RuleLocator::__new_code_rule_locator(
                    ::core::concat!(::core::module_path!(), ":", ::core::line!()),
                    false,
                )
            },
        )
    };
    ($error:expr, $rule:literal $(,)?) => {
        $crate::Error::with_locator($error, const { $crate::error::RuleLocator::__new_code_rule_locator($rule, true) })
    };
}

#[derive(Serialize, TS, Clone, Debug, thiserror::Error)]
#[error("{message}")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub detail: Option<ErrorDetail>,
    #[serde(skip)]
    #[ts(skip)]
    diagnostic: Option<Box<ErrorDiagnostic>>,
    #[serde(skip)]
    #[ts(skip)]
    localization: Option<Box<ErrorLocalization>>,
}

// Futures and Results carry Error inline, so keep its size at 72 bytes on native 64-bit targets and 36 on wasm32.
const _: () = assert!(size_of::<Error>() == 9 * size_of::<usize>());

// Keep diagnostics and presentation data behind Error's two existing pointers.
#[derive(Debug, Default, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
struct ErrorLocalization {
    message: Option<Message>,
    hint: Option<Message>,
    native_detail: Option<NativeErrorDetail>,
}

impl Clone for ErrorLocalization {
    fn clone(&self) -> Self {
        Self { message: self.message.clone(), hint: self.hint.clone(), native_detail: None }
    }
}

#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
enum NativeErrorDetail {
    Database(String),
    Storage {
        sentence: String,
        #[engine_owners(ignore = "diagnostic filesystem path is display data")]
        path: Option<PathBuf>,
    },
}

impl std::fmt::Debug for NativeErrorDetail {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NativeErrorDetail")
    }
}

impl IoFailure {
    fn message(self) -> Message {
        match self {
            Self::NotFound => crate::message!("common.error.file.not_found"),
            Self::Permission => crate::message!("common.error.file.permission"),
            Self::Full => crate::message!("common.error.file.full"),
            Self::Corrupt => crate::message!("common.error.file.invalid"),
            Self::Other => crate::message!("common.error.file.other"),
        }
    }
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<Message>) -> Self {
        Self { code, message: String::new(), hint: None, detail: None, diagnostic: None, localization: None }
            .with_message(message)
    }

    pub fn with_message(mut self, message: impl Into<Message>) -> Self {
        let message = message.into();
        self.message = message.render();
        self.set_source(message, |localization| &mut localization.message);
        self
    }

    pub fn with_hint(mut self, hint: impl Into<Message>) -> Self {
        let hint = hint.into();
        self.hint = Some(hint.render());
        self.set_source(hint, |localization| &mut localization.hint);
        self
    }

    fn set_source(&mut self, message: Message, field: fn(&mut ErrorLocalization) -> &mut Option<Message>) {
        if message.is_translatable() {
            *field(self.localization.get_or_insert_with(Default::default)) = Some(message);
        } else if let Some(localization) = &mut self.localization {
            *field(localization) = None;
        }
    }

    pub fn message_source(&self) -> Message {
        self.localization
            .as_ref()
            .and_then(|localization| localization.message.clone())
            .unwrap_or_else(|| Message::from(self.message.clone()))
    }

    pub fn hint_source(&self) -> Option<Message> {
        self.localization
            .as_ref()
            .and_then(|localization| localization.hint.clone())
            .or_else(|| self.hint.clone().map(Message::from))
    }

    /// Record the reason for an auxiliary read failure without copying diagnostic output.
    /// Only a complete, argument-free catalog sentence can stand in for its failure class.
    pub fn summary_message(&self) -> Message {
        // A database that is at its limit says more than that the read stopped.
        let pressure = ErrorDetail::CollectionStopped(crate::error_detail::CollectionStop::Pressure);
        let at_capacity =
            self.detail == Some(pressure) && self.diagnostic().is_some_and(|diagnostic| diagnostic.class.is_some());
        if let Some(ErrorDetail::CollectionStopped(stop)) = self.detail
            && !at_capacity
        {
            return stop.message();
        }
        if let Some(message) =
            self.localization.as_ref().and_then(|source| source.message.as_ref()).and_then(Self::static_message)
        {
            return message;
        }
        match self.diagnostic().and_then(|diagnostic| diagnostic.class) {
            Some(FailureClass::Database { kind, .. }) => kind.message(),
            Some(FailureClass::Io { kind, .. }) => kind.message(),
            _ => match self.code {
                ErrorCode::PermissionDenied | ErrorCode::AuthFailed => DatabaseFailure::Permission.message(),
                ErrorCode::Timeout => DatabaseFailure::Timeout.message(),
                ErrorCode::NotFound => DatabaseFailure::MissingObject.message(),
                _ => DatabaseFailure::Other.message(),
            },
        }
    }

    pub fn summary_hint(&self) -> Option<Message> {
        Self::static_message(self.localization.as_ref()?.hint.as_ref()?)
    }

    fn static_message(source: &Message) -> Option<Message> {
        let (_, arguments) = source.as_catalog()?;
        (arguments.is_empty() && source.is_catalog_message()).then(|| source.clone())
    }

    pub fn with_detail(mut self, detail: ErrorDetail) -> Self {
        self.detail = Some(detail);
        self
    }

    #[doc(hidden)]
    pub fn with_locator(mut self, locator: RuleLocator) -> Self {
        self.diagnostic.get_or_insert_with(Default::default).locator = Some(locator);
        self
    }

    pub fn with_class(mut self, class: FailureClass) -> Self {
        self.diagnostic.get_or_insert_with(Default::default).class = Some(class);
        self
    }

    pub fn with_pressure(mut self, reading: PressureReading) -> Self {
        self.diagnostic.get_or_insert_with(Default::default).pressure = Some(reading);
        self
    }

    /// The account of the whole read. An answer that this error already refused stays named.
    pub fn with_stopped_read(mut self, read: Option<StoppedRead>) -> Self {
        if let Some(mut read) = read {
            let known = &mut self.diagnostic.get_or_insert_with(Default::default).stopped_read;
            read.refused = read.refused.or_else(|| known.take()?.refused);
            *known = Some(read);
        }
        self
    }

    /// Say which answer of the server ended the read.
    pub fn with_refused_answer(mut self, answer: RefusedAnswer) -> Self {
        let read = &mut self.diagnostic.get_or_insert_with(Default::default).stopped_read;
        read.get_or_insert_with(StoppedRead::ended).refused = Some(answer);
        self
    }

    pub fn refused_answer(&self) -> Option<&RefusedAnswer> {
        self.diagnostic()?.stopped_read.as_ref()?.refused.as_ref()
    }

    pub fn with_refusal(mut self, refusal: SourceRefusal) -> Self {
        self.diagnostic.get_or_insert_with(Default::default).refusal = Some(refusal);
        self
    }

    pub fn diagnostic(&self) -> Option<&ErrorDiagnostic> {
        self.diagnostic.as_deref()
    }

    /// Whether the server refused because the login lacks a right. Where it had another reason, the detail or the class
    /// says so.
    pub fn is_about_a_right(&self) -> bool {
        let class = self.diagnostic().and_then(|diagnostic| diagnostic.class);
        self.code == ErrorCode::PermissionDenied
            && self.detail.is_none()
            && matches!(class, None | Some(FailureClass::Database { kind: DatabaseFailure::Permission, .. }))
    }

    /// Word a native failure from code-owned facts. A driver-supplied code must have a known code shape.
    pub fn database(code: ErrorCode, kind: DatabaseFailure, native_code: Option<DatabaseCode>) -> Self {
        let class = kind.message();
        let message = match native_code {
            Some(code) => crate::message!("common.error.database.with_code", class = class, code = code.to_string()),
            None => crate::message!("common.error.database.without_code", class = class),
        };
        Self::new(code, message).with_class(FailureClass::Database { kind, code: native_code })
    }

    /// The same answer of the database in another class, for whoever knows more than its code says.
    pub fn as_database_failure(self, kind: DatabaseFailure) -> Self {
        let code = self.diagnostic().and_then(ErrorDiagnostic::native_code);
        let class = Self::database(self.code, kind, code);
        let words = class.message_source();
        self.with_class(FailureClass::Database { kind, code }).with_message(words)
    }

    /// Retain a database driver's text for an authorized, immediate operation response.
    pub fn attach_native_detail(mut self, text: String) -> Self {
        if matches!(self.diagnostic().and_then(|diagnostic| diagnostic.class), Some(FailureClass::Database { .. })) {
            self.localization.get_or_insert_with(Default::default).native_detail =
                Some(NativeErrorDetail::Database(text));
        }
        self
    }

    /// Report a file operation with a portable class. The path never enters the shared message.
    pub fn file(code: ErrorCode, path: &Path, cause: &std::io::Error) -> Self {
        let kind = IoFailure::from(cause.kind());
        Self::new(code, kind.message())
            .with_class(FailureClass::Io { kind, code: None })
            .with_os_error(cause, Some(path))
    }

    /// Native OS errors may add local detail. A synthetic error might contain arbitrary input.
    pub fn with_os_error(self, cause: &std::io::Error, path: Option<&Path>) -> Self {
        let Some(code) = cause.raw_os_error() else { return self };
        self.with_class(FailureClass::Io { kind: IoFailure::from(cause.kind()), code: Some(StorageCode::Os(code)) })
            .attach_storage_detail(cause.to_string(), path)
    }

    /// Retain the system's sentence and any known path for an immediate local operation response.
    pub fn attach_storage_detail(mut self, sentence: String, path: Option<&Path>) -> Self {
        if matches!(self.diagnostic().and_then(|diagnostic| diagnostic.class), Some(FailureClass::Io { .. })) {
            self.localization.get_or_insert_with(Default::default).native_detail =
                Some(NativeErrorDetail::Storage { sentence, path: path.map(Path::to_path_buf) });
        }
        self
    }

    fn native_detail(&self) -> Option<&NativeErrorDetail> {
        self.localization.as_ref()?.native_detail.as_ref()
    }

    /// Remove private presentation data before handing the error to a shared consumer.
    pub fn without_native_detail(mut self) -> Self {
        if let Some(localization) = &mut self.localization {
            localization.native_detail = None;
        }
        self
    }

    /// Attach the diagnostic carried by a live operation result.
    pub fn with_diagnostic(mut self, diagnostic: Box<ErrorDiagnostic>) -> Self {
        self.diagnostic = Some(diagnostic);
        self
    }

    /// Keep a safe diagnostic when translating an error to an existing public business problem.
    pub fn with_diagnostic_from(mut self, cause: &Error) -> Self {
        self.diagnostic = cause.diagnostic.clone();
        self
    }

    pub fn invalid(message: impl Into<Message>) -> Self {
        Error::new(ErrorCode::InvalidInput, message)
    }

    pub fn not_found(message: impl Into<Message>) -> Self {
        Error::new(ErrorCode::NotFound, message)
    }

    pub fn internal(message: impl Into<Message>) -> Self {
        Error::new(ErrorCode::Internal, message)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Present private diagnostics to the person who just ran a local operation.
pub fn local_operation_error_detail(error: &Error) -> Option<String> {
    match (error.diagnostic()?.class?, error.native_detail()?) {
        (FailureClass::Database { .. }, NativeErrorDetail::Database(detail)) => {
            Some(crate::t!("common.error.native_detail", detail = detail))
        }
        (FailureClass::Io { .. }, NativeErrorDetail::Storage { sentence, path: None }) => {
            Some(crate::t!("common.error.system_detail", detail = sentence))
        }
        (FailureClass::Io { .. }, NativeErrorDetail::Storage { sentence, path: Some(path) }) => {
            Some(crate::t!("common.error.system_detail_at_path", detail = sentence, path = path.display().to_string()))
        }
        _ => None,
    }
}

/// A query-granted route's failed operation. The evidence owns that exact error.
#[derive(Debug)]
pub struct AdmittedQueryFailure(Error);

/// The route and query grant read together by the engine before dispatch.
pub struct AdmittedAgentRoute<Route> {
    route: Route,
    query_granted: bool,
}

/// Only engine admission may call this cross-crate bridge, which binds the grant to the exact saved route.
/// The boundary check pins the product call site because Rust lacks inter-crate privacy and deliberate in-process embedder calls are outside this guarantee.
#[doc(hidden)]
pub fn bind_agent_error_route<Route>(route: Route, query_granted: bool) -> AdmittedAgentRoute<Route> {
    AdmittedAgentRoute { route, query_granted }
}

impl<Route> AdmittedAgentRoute<Route> {
    pub fn route(&self) -> &Route {
        &self.route
    }

    /// Only the engine's admitted operations may call this cross-crate bridge, which binds a failure to the original grant.
    /// The boundary check pins the product call sites because Rust lacks inter-crate privacy and deliberate in-process embedder calls are outside this guarantee.
    #[doc(hidden)]
    pub async fn run_agent_error_route<T>(
        &self,
        operation: impl AsyncFnOnce(&Route) -> Result<T>,
    ) -> Result<T, AgentReadFailure> {
        operation(&self.route).await.map_err(|error| {
            if self.query_granted {
                AgentReadFailure::AdmittedQuery(AdmittedQueryFailure(error))
            } else {
                AgentReadFailure::Ordinary(error)
            }
        })
    }
}

/// A failed route-bound operation and the grant that governed its dispatch.
#[derive(Debug)]
pub enum AgentReadFailure {
    Ordinary(Error),
    AdmittedQuery(AdmittedQueryFailure),
}

impl AgentReadFailure {
    pub fn error(&self) -> &Error {
        match self {
            Self::Ordinary(error) => error,
            Self::AdmittedQuery(failure) => &failure.0,
        }
    }

    pub fn into_error(self) -> Error {
        match self {
            Self::Ordinary(error) => error,
            Self::AdmittedQuery(failure) => failure.0,
        }
    }
}

/// Render the MCP error body. Private detail is available only on the admitted failure itself.
pub fn mcp_operation_error(failure: Result<&AdmittedQueryFailure, &Error>) -> serde_json::Value {
    use serde_json::json;

    let error = match failure {
        Ok(admitted) => &admitted.0,
        Err(error) => error,
    };
    let class = error.diagnostic().and_then(|d| d.class);
    if let Some(class @ FailureClass::Io { kind, .. }) = class {
        // A trusted file caller can receive the path in a localized message or hint.
        let mut public = Error::new(error.code, kind.message());
        public.detail = error.detail;
        let mut response = json!(public);
        response["class"] = json!(class.label());
        return response;
    }
    let mut response = json!(error);
    if let Some(class @ FailureClass::Database { code, .. }) = class {
        response["class"] = json!(class.label());
        if let Some(code) = code {
            response["native_code"] = json!(code);
        }
        if failure.is_ok()
            && let Some(NativeErrorDetail::Database(detail)) = error.native_detail()
        {
            response["native_detail"] = json!(detail);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error_detail::CollectionStop;

    #[test]
    fn auxiliary_failure_summaries_exclude_diagnostics_and_keep_the_typed_class() {
        let private = "private-auxiliary-reply-318";
        let failure = Error::database(ErrorCode::QueryFailed, DatabaseFailure::Contention, None)
            .attach_native_detail(private.into())
            .with_hint(private);
        assert_eq!(failure.summary_message(), DatabaseFailure::Contention.message());
        assert_eq!(failure.summary_hint(), None);
        let stopped = failure.with_detail(ErrorDetail::CollectionStopped(CollectionStop::SourceNotReady));
        assert_eq!(stopped.summary_message(), CollectionStop::SourceNotReady.message());

        let mut static_reason = Error::new(ErrorCode::Timeout, crate::message!("model.limits.timeout"));
        static_reason.message = private.into();
        assert_eq!(static_reason.summary_message(), crate::message!("model.limits.timeout"));
    }

    #[test]
    fn file_errors_keep_paths_local_and_never_repeat_custom_errors() {
        let marker = "CANARY_FILE_ERROR_05b4";
        let path = Path::new(marker);
        let cause = std::io::Error::from_raw_os_error(2);
        let error = Error::file(ErrorCode::NotFound, path, &cause);
        assert!(local_operation_error_detail(&error).unwrap().contains(marker));
        assert!(local_operation_error_detail(&error.clone()).is_none());
        assert!(!serde_json::to_string(&error).unwrap().contains(marker));
        assert!(!format!("{error:?}").contains(marker));
        assert_eq!(error.code, ErrorCode::NotFound);
        assert_eq!(error.diagnostic().unwrap().class.unwrap().storage_code(), Some(StorageCode::Os(2)));

        let synthetic = std::io::Error::new(std::io::ErrorKind::InvalidData, marker);
        let invalid = Error::file(ErrorCode::InvalidInput, path, &synthetic);
        assert!(local_operation_error_detail(&invalid).is_none());
        assert!(!serde_json::to_string(&invalid).unwrap().contains(marker));
        assert_eq!(
            invalid.diagnostic().unwrap().class,
            Some(FailureClass::Io { kind: IoFailure::Corrupt, code: None })
        );
    }

    #[test]
    fn replacing_one_localized_source_leaves_the_other_source_and_diagnostic_intact() {
        let message = crate::message!("collection.source_stopped");
        let hint = crate::message!("delivery.integrity");
        let error = crate::locate_error!(Error::internal(message.clone()).with_hint(hint.clone()), "capture.shape");
        assert_eq!(error.message_source(), message);
        assert_eq!(error.hint_source(), Some(hint.clone()));

        let diagnostic = error.diagnostic().cloned();
        let raw_message = error.clone().with_message("replacement message");
        assert_eq!(raw_message.message_source(), Message::from("replacement message"));
        assert_eq!(raw_message.hint_source(), Some(hint));
        assert_eq!(raw_message.diagnostic(), diagnostic.as_ref());

        let raw_hint = error.with_hint("replacement hint");
        assert_eq!(raw_hint.message_source(), message);
        assert_eq!(raw_hint.hint_source(), Some(Message::from("replacement hint")));
        assert_eq!(raw_hint.diagnostic(), diagnostic.as_ref());
    }

    #[test]
    fn locators_preserve_details_and_stay_out_of_shared_serialization() {
        let original = CollectionStop::InvalidPage.error();
        let invocation_line = line!() + 1;
        let located = crate::locate_error!(original.clone());
        assert_eq!(
            located.diagnostic().unwrap().locator_in_test(),
            Some(format!("{}:{invocation_line}", module_path!()).as_str())
        );
        let named = crate::locate_error!(located, "snapshot.selection.shape")
            .with_class(FailureClass::Io { kind: IoFailure::Corrupt, code: None });
        assert_eq!(named.diagnostic().unwrap().locator_in_test(), Some("snapshot.selection.shape"));
        assert_eq!(CollectionStop::from_error(&named), CollectionStop::InvalidPage);
        assert_eq!(serde_json::to_value(named).unwrap(), serde_json::to_value(original).unwrap());
    }

    #[test]
    fn the_account_of_a_read_keeps_the_answer_that_was_refused_first() {
        let column = |name: &str| RefusedAnswer::column(name, ExpectedValue::Text, FoundValue::Null);
        let account = |refused| StoppedRead { step: Some(ReadStep::Page), refused, ..StoppedRead::ended() };
        let error = CollectionStop::InvalidPage.error();
        assert_eq!(error.refused_answer(), None);
        let refused = error.clone().with_refused_answer(column("first"));
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
        assert_eq!(refused.refused_answer(), Some(&column("first")));
        let known = |error: Error| error.diagnostic().unwrap().stopped_read.clone().unwrap();
        assert_eq!(known(refused.clone()), StoppedRead { refused: Some(column("first")), ..StoppedRead::ended() });
        for (given, kept) in [(None, "first"), (Some(column("second")), "second")] {
            let read = known(refused.clone().with_stopped_read(Some(account(given))));
            assert_eq!(read, account(Some(column(kept))));
        }
        assert_eq!(refused.clone().with_stopped_read(None).refused_answer(), Some(&column("first")));
        assert_eq!(known(error.with_stopped_read(Some(account(None)))), account(None));
        // Naming another answer keeps what is known about the read.
        let named = refused.with_stopped_read(Some(account(None))).with_refused_answer(column("last"));
        assert_eq!(known(named), account(Some(column("last"))));
    }

    #[test]
    fn attaching_native_detail_requires_a_native_diagnostic() {
        let error = Error::internal("ordinary failure").attach_native_detail("private-driver-canary".into());
        assert!(local_operation_error_detail(&error).is_none());
    }

    #[test]
    fn mcp_projects_integer_codes_and_refuses_native_detail_without_evidence() {
        let error = || {
            Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, Some(DatabaseCode::Number(245)))
                .attach_native_detail("private-driver-canary".into())
        };
        let ordinary = error();
        let body = mcp_operation_error(Err(&ordinary));
        assert_eq!(body["native_code"], 245);
        assert!(body.get("native_detail").is_none());
        let admitted = AdmittedQueryFailure(error());
        assert_eq!(mcp_operation_error(Ok(&admitted))["native_detail"], "private-driver-canary");
    }

    #[test]
    fn an_admitted_storage_failure_keeps_its_detail_local() {
        const MARKER: &str = "private-storage-path-canary";
        const SENTENCE: &str = "private-system-sentence-canary";
        let error = Error::internal("Storage failed")
            .with_class(FailureClass::Io { kind: IoFailure::Other, code: Some(StorageCode::Os(24)) })
            .attach_storage_detail(SENTENCE.into(), Some(Path::new(MARKER)));

        let local = local_operation_error_detail(&error).unwrap();
        assert!(local.contains(MARKER));
        assert!(local.contains(SENTENCE));
        assert!(local_operation_error_detail(&error.clone()).is_none());
        assert_eq!(error.clone().diagnostic(), error.diagnostic());
        let diagnostic = error.diagnostic().cloned();
        let public_error = serde_json::to_value(&error).unwrap();
        let admitted = AdmittedQueryFailure(error);
        let mcp = mcp_operation_error(Ok(&admitted));
        assert_eq!(mcp, mcp_operation_error(Err(&admitted.0)));
        assert_eq!(mcp["class"], "io.other");
        assert_eq!(mcp["message"], crate::t!("common.error.file.other"));
        assert!(mcp["hint"].is_null());
        for public in [mcp.to_string(), format!("{admitted:?}")] {
            assert!(!public.contains(MARKER));
            assert!(!public.contains(SENTENCE));
        }
        let stripped = admitted.0.without_native_detail();
        assert_eq!(stripped.diagnostic(), diagnostic.as_ref());
        assert_eq!(serde_json::to_value(&stripped).unwrap(), public_error);
        assert!(local_operation_error_detail(&stripped).is_none());
    }
}
