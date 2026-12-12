//! Typed details and the conversions that attach them to a failure.

use crate::{Error, ErrorCode, ErrorDetail, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum StatementProblem {
    Lexical(LexError),
    Empty,
    Multiple,
}

impl StatementProblem {
    pub fn is_unclosed(self) -> bool {
        matches!(
            self,
            Self::Lexical(LexError::UnclosedQuote | LexError::UnclosedComment | LexError::UnclosedDollarQuote)
        )
    }
}

/// Why text can't be lexed with confidence.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum LexError {
    /// The SQL input exceeds the lexical byte budget.
    InputTooLarge,
    /// A quoted string or name never closes: the one lexing error that depends on the server's settings.
    UnclosedQuote,
    /// A `/* … */` comment never closes.
    UnclosedComment,
    /// A Postgres `$$`-quoted string never closes.
    UnclosedDollarQuote,
    /// A MySQL executable comment (`/*! … */`), which the server runs.
    ExecutableComment,
    /// A control character or unusual whitespace outside a string, which a server may read differently.
    UnusualWhitespace,
}

impl LexError {
    /// What a person reads about it.
    pub fn message(self) -> String {
        match self {
            LexError::InputTooLarge => t!("core.sql.lex.input_too_large"),
            LexError::UnclosedQuote => t!("core.sql.lex.unclosed_quote"),
            LexError::UnclosedComment => t!("core.sql.lex.unclosed_comment"),
            LexError::UnclosedDollarQuote => t!("core.sql.lex.unclosed_dollar_quote"),
            LexError::ExecutableComment => t!("core.sql.lex.executable_comment"),
            LexError::UnusualWhitespace => t!("core.sql.lex.unusual_whitespace"),
        }
    }
}

impl From<LexError> for Error {
    fn from(e: LexError) -> Error {
        Error::invalid(e.message()).with_detail(ErrorDetail::Statement(StatementProblem::Lexical(e)))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum OutboxProblem {
    Locked,
    Capacity,
    RecoveryRequired,
    SourceUnconfirmed,
    Integrity,
    UnsupportedFormat,
    MissingCapture,
    Storage,
    InvalidLimits,
}
#[cfg(not(culprit_browser_catalog))]
impl OutboxProblem {
    pub fn error(self) -> Error {
        let message = match self {
            Self::Locked => t!("outbox.locked"),
            Self::Capacity => t!("outbox.capacity"),
            Self::RecoveryRequired => t!("outbox.recovery_required"),
            Self::SourceUnconfirmed => t!("outbox.source_unconfirmed"),
            Self::Integrity => t!("outbox.integrity"),
            Self::UnsupportedFormat => t!("outbox.unsupported_format"),
            Self::MissingCapture => t!("outbox.missing_capture"),
            Self::Storage => t!("outbox.storage"),
            Self::InvalidLimits => t!("outbox.invalid_limits"),
        };
        Error::new(ErrorCode::QueryFailed, message).with_detail(ErrorDetail::Outbox(self))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum CollectionStop {
    Pending,
    Cancelled,
    CancellationUnconfirmed,
    TimedOut,
    PageLimit,
    QueryLimit,
    ByteLimit,
    RowLimit,
    Pressure,
    PressureUnavailable,
    SourceChanged,
    SourceUnavailable,
    /// The requested retained window has not closed at the native source yet; retry its exact bounds.
    SourceNotReady,
    StorageFailed,
    InvalidPage,
    MissingDefinitions,
    RetentionGap,
}

impl CollectionStop {
    /// A cause the original read owner could record when requesting a stop.
    pub fn is_stop_request(self) -> bool {
        !matches!(self, Self::Pending | Self::CancellationUnconfirmed)
    }

    pub fn message(self) -> crate::i18n::Message {
        match self {
            Self::TimedOut => crate::message!("model.limits.timeout"),
            Self::CancellationUnconfirmed => crate::message!("collection.cancellation_unconfirmed"),
            Self::SourceNotReady => crate::message!("collection.source_not_ready"),
            _ => crate::message!("collection.source_stopped"),
        }
    }

    pub fn error(self) -> Error {
        let error = match self {
            Self::TimedOut => crate::limits::timeout_error(),
            Self::CancellationUnconfirmed => {
                Error::new(ErrorCode::QueryFailed, t!("collection.cancellation_unconfirmed"))
            }
            Self::SourceNotReady => Error::new(ErrorCode::QueryFailed, t!("collection.source_not_ready")),
            _ => Error::new(ErrorCode::QueryFailed, t!("collection.source_stopped")),
        };
        error.with_detail(ErrorDetail::CollectionStopped(self))
    }

    pub fn from_error(error: &Error) -> Self {
        if let Some(ErrorDetail::CollectionStopped(reason)) = error.detail {
            return reason;
        }
        match error.code {
            ErrorCode::Timeout => Self::TimedOut,
            _ => Self::SourceUnavailable,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum DeliveryProblem {
    InvalidContract,
    DestinationChanged,
    Fenced,
    Conflict,
    Integrity,
    Capacity,
    Storage,
    Transport,
    NotReady,
    UnsupportedSchema,
}
impl DeliveryProblem {
    pub fn error(self) -> Error {
        let message = match self {
            Self::InvalidContract => t!("delivery.invalid_contract"),
            Self::DestinationChanged => t!("delivery.destination_changed"),
            Self::Fenced => t!("delivery.fenced"),
            Self::Conflict => t!("delivery.conflict"),
            Self::Integrity => t!("delivery.integrity"),
            Self::Capacity => t!("delivery.capacity"),
            Self::Storage => t!("delivery.storage"),
            Self::Transport => t!("delivery.transport"),
            Self::NotReady => t!("delivery.not_ready"),
            Self::UnsupportedSchema => t!("delivery.unsupported_schema"),
        };
        Error::new(ErrorCode::QueryFailed, message).with_detail(ErrorDetail::Delivery(self))
    }
}
