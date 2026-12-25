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
    /// One entry is over a fixed limit, so waiting cannot help it.
    Capacity,
    CapturesFull,
    BytesFull,
    RecoveryRequired,
    SourceUnconfirmed,
    Integrity,
    /// The local copy of a capture no longer matches the one in the archive, which is complete.
    OnlyArchiveIntact,
    UnsupportedFormat,
    MissingCapture,
    Storage,
    InvalidLimits,
}
#[cfg(not(culprit_browser_catalog))]
impl OutboxProblem {
    /// Refused for now: delivery or analysis of what is already queued makes room.
    pub fn is_full(self) -> bool {
        matches!(self, Self::CapturesFull | Self::BytesFull)
    }

    pub fn refused_for_room(error: &Error) -> bool {
        matches!(error.detail, Some(ErrorDetail::Outbox(problem)) if problem.is_full())
    }

    pub fn error(self) -> Error {
        let message = match self {
            Self::Locked => crate::message!("outbox.locked"),
            Self::Capacity => crate::message!("outbox.capacity"),
            Self::CapturesFull => crate::message!("outbox.captures_full"),
            Self::BytesFull => crate::message!("outbox.bytes_full"),
            Self::RecoveryRequired => crate::message!("outbox.recovery_required"),
            Self::SourceUnconfirmed => crate::message!("outbox.source_unconfirmed"),
            Self::Integrity => crate::message!("outbox.integrity"),
            Self::OnlyArchiveIntact => crate::message!("outbox.only_archive_intact"),
            Self::UnsupportedFormat => crate::message!("outbox.unsupported_format"),
            Self::MissingCapture => crate::message!("outbox.missing_capture"),
            Self::Storage => crate::message!("outbox.storage"),
            Self::InvalidLimits => crate::message!("outbox.invalid_limits"),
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
    /// The collector itself wasn't ready in time to start the read that it had just admitted. Nothing was sent.
    AdmissionExpired,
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
            Self::AdmissionExpired => crate::message!("collection.admission_expired"),
            _ => crate::message!("collection.source_stopped"),
        }
    }

    pub fn error(self) -> Error {
        let error = match self {
            Self::TimedOut => crate::limits::timeout_error(),
            _ => Error::new(ErrorCode::QueryFailed, self.message()),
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
#[cfg(not(culprit_browser_catalog))]
impl DeliveryProblem {
    pub fn error(self) -> Error {
        let message = match self {
            Self::InvalidContract => crate::message!("delivery.invalid_contract"),
            Self::DestinationChanged => crate::message!("delivery.destination_changed"),
            Self::Fenced => crate::message!("delivery.fenced"),
            Self::Conflict => crate::message!("delivery.conflict"),
            Self::Integrity => crate::message!("delivery.integrity"),
            Self::Capacity => crate::message!("delivery.capacity"),
            Self::Storage => crate::message!("delivery.storage"),
            Self::Transport => crate::message!("delivery.transport"),
            Self::NotReady => crate::message!("delivery.not_ready"),
            Self::UnsupportedSchema => crate::message!("delivery.unsupported_schema"),
        };
        Error::new(ErrorCode::QueryFailed, message).with_detail(ErrorDetail::Delivery(self))
    }
}
