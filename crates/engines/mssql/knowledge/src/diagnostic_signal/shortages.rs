//! What a request of SQL Server waits for when the server or its database is short of it. The server doesn't say in a request
//! which pool or which gate that is, so everybody who waits for the same is in the same trouble.
use super::{MssqlDiagnosticSignal as Signal, valid_work};
use crate::activity::waits::mechanism;
use culprit_check_kit::{
    incident_limit::{Extent, IncidentLimit, WaitLimit},
    own_signals::{GeneralQuestion, SeenWait, SignalKind, SignalName, SignalWords, Unanswered},
};
use culprit_model::{
    ActivityKey, NativeIdentity,
    i18n::{CatalogKey, Message},
    key, message,
    waits::WaitMechanism,
};
use culprit_protocol::{
    ActivityWaitClass,
    activity::{ActivityPoint, CodeIdentity},
    blocking::Contended,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, convert::Infallible};
use ts_rs::TS;

/// A request waits, and none survives the process.
pub(super) const NO_REQUEST_SURVIVES: IncidentRecovery<Infallible> =
    IncidentRecovery::CompleteScope(AfterRestart::Over);

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct WaitingRequest {
    pub key: ActivityKey,
    pub statement_identity: Option<NativeIdentity>,
    /// The text of a request that had no current statement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<CodeIdentity>,
}

impl WaitingRequest {
    pub fn of<S, L>(point: &ActivityPoint<S, L>) -> Self {
        Self {
            key: point.key.clone(),
            statement_identity: point.statement_identity.clone(),
            code: point.code_without_a_statement().cloned(),
        }
    }

    pub(super) fn is_valid(&self) -> bool {
        valid_work(self.statement_identity.as_ref(), self.code.as_ref())
    }
}

pub const REQUEST_MEMORY: SignalKind<Signal> = SignalKind {
    of: TroubleOf::Server,
    opened_by: crate::questions::POLLS,
    asks: Asks::Reads(&["mssql.focused-request-memory", "mssql.statement-definitions"]),
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: crate::who::MEMORY,
    names: &[],
    over: NO_REQUEST_SURVIVES,
    shown_by: |wait| matches!(wait, SeenWait::Of(ActivityWaitClass::ExecutionGrant)).then(Extent::default),
    words: SignalWords {
        name: || SignalName::Kind("memory"),
        first_question: GeneralQuestion::AboutTheRequestAndOthers,
        in_common: |_| Some(Cow::Borrowed("query memory")),
        waits_for: |_| Some(Contended::Shortage(ActivityWaitClass::ExecutionGrant)),
        unanswered: Unanswered::AroundTheWait {
            waited: |_| key!("incident.unanswered.mssql.memory"),
            action: |_| message!("incident.unanswered.mssql.action.memory"),
        },
    },
};

pub const COMPILATION_ADMISSION: SignalKind<Signal> = SignalKind {
    of: TroubleOf::Server,
    opened_by: crate::questions::POLLS,
    asks: Asks::Reads(&[
        "mssql.focused-compiler-admission",
        "mssql.focused-shared-compiler-admission",
        crate::questions::COMPILATIONS,
    ]),
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: crate::who::COMPILING,
    names: &[],
    over: NO_REQUEST_SURVIVES,
    shown_by: |wait| matches!(wait, SeenWait::Of(ActivityWaitClass::CompilationAdmission)).then(Extent::default),
    words: SignalWords {
        name: || SignalName::Kind("compilation"),
        first_question: GeneralQuestion::AboutTheRequestAndOthers,
        in_common: |_| Some(Cow::Borrowed("compiling")),
        waits_for: |_| Some(Contended::Shortage(ActivityWaitClass::CompilationAdmission)),
        unanswered: Unanswered::AroundTheWait {
            waited: |_| key!("incident.unanswered.mssql.compilation"),
            action: |_| message!("incident.unanswered.mssql.action.compilation"),
        },
    },
};

// No poll shows a text, and the other question of these two reads none of whoever has gone on.
pub const WORKER_STARVATION: SignalKind<Signal> = SignalKind {
    of: TroubleOf::Server,
    opened_by: crate::questions::POLLS,
    asks: Asks::Reads(&["mssql.worker-starvation", "mssql.blocking"]),
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: culprit_check_kit::who::WORKERS,
    names: &[],
    over: NO_REQUEST_SURVIVES,
    shown_by: |wait| matches!(wait, SeenWait::Of(ActivityWaitClass::WorkerQueue)).then(Extent::default),
    words: SignalWords {
        name: || SignalName::Own(message!("view.worker_starvation.question")),
        first_question: GeneralQuestion::AboutThoseInvolved,
        in_common: |_| Some(Cow::Borrowed("workers")),
        waits_for: |_| Some(Contended::Shortage(ActivityWaitClass::WorkerQueue)),
        unanswered: Unanswered::AroundTheWait {
            waited: |_| key!("incident.unanswered.mssql.worker"),
            action: |_| message!("incident.unanswered.mssql.action.worker"),
        },
    },
};

/// Whose limit on the log a request ran into, or why SQL Server lowered it. Those who share the limit can have used it up too.
/// https://learn.microsoft.com/azure/azure-sql/database/resource-limits-logical-server#transaction-log-rate-governance
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum LogWriteLimit {
    /// Its own, also if a part of Hyperscale lowers it.
    Database,
    Pool,
    Server,
    /// A copy of the database that takes over after a failure doesn't keep up.
    Replica,
    /// The copy in another region has less compute than the primary.
    GeoSecondary,
    /// Without the limit, the log could run out of space.
    LogSpace,
    /// The name of the wait doesn't say it, and Microsoft doesn't either.
    NotSaid,
}

impl LogWriteLimit {
    pub fn of(native_wait: Option<&str>) -> Self {
        match native_wait {
            Some("LOG_RATE_GOVERNOR") => Self::Database,
            Some("POOL_LOG_RATE_GOVERNOR") => Self::Pool,
            Some("INSTANCE_LOG_RATE_GOVERNOR") => Self::Server,
            Some("HADR_THROTTLE_LOG_RATE_SEND_RECV_QUEUE_SIZE") => Self::Replica,
            Some("HADR_THROTTLE_LOG_RATE_MISMATCHED_SLO") => Self::GeoSecondary,
            Some("HADR_THROTTLE_LOG_RATE_LOG_SIZE") => Self::LogSpace,
            Some(native) if matches!(mechanism(native), Some(WaitMechanism::LogRateGovernance(_))) => Self::Database,
            _ => Self::NotSaid,
        }
    }

    fn waited(self) -> CatalogKey<'static> {
        match self {
            Self::Database => key!("incident.unanswered.mssql.log_rate"),
            Self::Pool => key!("incident.unanswered.mssql.log_rate_of_pool"),
            Self::Server => key!("incident.unanswered.mssql.log_rate_of_server"),
            Self::Replica => key!("incident.unanswered.mssql.log_rate_of_replica"),
            Self::GeoSecondary => key!("incident.unanswered.mssql.log_rate_of_geo_secondary"),
            Self::LogSpace => key!("incident.unanswered.mssql.log_rate_of_log_space"),
            Self::NotSaid => key!("incident.unanswered.mssql.log_rate_not_said"),
        }
    }

    fn action(self) -> Message {
        match self {
            Self::Pool | Self::Server => message!("incident.unanswered.mssql.action.shared_log_rate"),
            Self::GeoSecondary => message!("incident.unanswered.mssql.action.geo_secondary"),
            Self::LogSpace => message!("incident.unanswered.mssql.action.log_space"),
            Self::Database | Self::Replica | Self::NotSaid => message!("incident.unanswered.mssql.action.log_rate"),
        }
    }
}

/// An affected request, and no proof that this query caused the limit of the service.
pub const LOG_RATE_GOVERNANCE: SignalKind<Signal> = SignalKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::POLLS,
    asks: Asks::Reads(&["mssql.blocking", "mssql.hyperscale-log-components"]),
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: crate::who::LOG_RATE,
    // Neither the wait nor any other column of a request says how much the service allows.
    names: &[],
    over: NO_REQUEST_SURVIVES,
    shown_by: |wait| matches!(wait, SeenWait::Of(ActivityWaitClass::LogRateGovernance)).then(Extent::default),
    words: SignalWords {
        name: || SignalName::Kind("log"),
        first_question: GeneralQuestion::AboutThoseInvolved,
        in_common: |_| Some(Cow::Borrowed("log rate")),
        waits_for: |_| Some(Contended::Shortage(ActivityWaitClass::LogRateGovernance)),
        unanswered: Unanswered::AroundTheWait {
            waited: |signal| signal.log_limit().waited(),
            action: |signal| signal.log_limit().action(),
        },
    },
};
