mod classification;
mod locator;

use crate::i18n::Message;
pub use classification::{FailureClass, HttpFailure, IoFailure};
#[doc(hidden)]
pub use locator::RuleLocator;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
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
#[derive(Serialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum ErrorDetail {
    Statement(crate::sql::StatementProblem),
    ActualPlanStatisticsUnavailable,
    ActualPlanExecutionPopulationUnverified,
    ActualPlanIdentityUnverified,
    ConnectionSecurity,
    /// The workspace journal was already owned before a native read could start.
    SourceAdmissionBusy,
    SessionActionChanged,
    CollectionStopped(crate::telemetry::CollectionStop),
    Outbox(crate::telemetry::OutboxProblem),
    Delivery(crate::telemetry::DeliveryProblem),
}

/// Safe diagnostic fields that a caller can explicitly expose on operator surfaces.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
pub struct ErrorDiagnostic {
    #[serde(default, deserialize_with = "locator::deserialize_reported", skip_serializing_if = "Option::is_none")]
    #[ts(type = "string", optional)]
    locator: Option<RuleLocator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub class: Option<FailureClass>,
}

impl ErrorDiagnostic {
    pub fn locator(&self) -> Option<&str> {
        self.locator.as_ref().map(RuleLocator::as_str)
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

// Keep the optional diagnostic and both message sources within Error's two-pointer inline budget.
#[derive(Clone, Debug, Default)]
struct ErrorLocalization {
    message: Option<Message>,
    hint: Option<Message>,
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

    pub fn diagnostic(&self) -> Option<&ErrorDiagnostic> {
        self.diagnostic.as_deref()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::CollectionStop;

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
            located.diagnostic().unwrap().locator(),
            Some(format!("{}:{invocation_line}", module_path!()).as_str())
        );
        let named =
            crate::locate_error!(located, "snapshot.selection.shape").with_class(FailureClass::Io(IoFailure::Corrupt));
        assert_eq!(named.diagnostic().unwrap().locator(), Some("snapshot.selection.shape"));
        assert_eq!(CollectionStop::from_error(&named), CollectionStop::InvalidPage);
        assert_eq!(serde_json::to_value(named).unwrap(), serde_json::to_value(original).unwrap());
    }
}
