//! The plain data the workspace takes and returns: connections as the app lists them, a new connection, a pasted
//! connection string read back, and the request and answer for a period's events.

use culprit_model::Secret;
use culprit_model::{
    AuthKind, EngineId, Environment,
    error::{Error, Result},
    t,
};
use culprit_protocol::connection::SshConfig;
use culprit_protocol::connection::{ConnectionSecurity, ConnectionSecurityInfo};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{AgentAccess, ReportSummary};

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct ConnectionInfo {
    pub name: String,
    /// Opaque device preference key. Stable across a rename, unrelated to authorization or route revisions.
    #[serde(default)]
    pub preference_scope: String,
    pub engine: EngineId,
    pub environment: Environment,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub user: Option<String>,
    pub auth: AuthKind,
    /// A password is available (keychain or environment variable). Only meaningful for password authentication.
    pub has_secret: bool,
    pub display: String,
    pub last_report: Option<ReportSummary>,
    /// Why `last_report` is missing although a scan may be there: its summary can't be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_report_error: Option<String>,
    /// What coding agents may do with this connection through `culprit mcp`.
    pub agent_access: AgentAccess,
    /// The application's query log scans read the statements from when the database keeps none (SQLite).
    pub query_log: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ssh: Option<SshConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub security: Option<ConnectionSecurityInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub save_warning: Option<ConnectionSaveWarning>,
}

/// A save committed successfully but could not finish a post-commit action.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionSaveWarning {
    DurabilityUnconfirmed,
    StandaloneReportsNotMoved,
    ReplacedReportsNotMoved,
}

/// A period on a connection's timeline. Everything is optional: by default the last 7 days.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
pub struct EventsRequest {
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
    /// The last N hours, instead of `start`.
    #[serde(default)]
    pub hours: Option<f64>,
    /// Read cloud metrics too (default: yes, for Amazon RDS and Azure databases).
    #[serde(default)]
    pub cloud: Option<bool>,
    /// Fetch cloud metrics again instead of using the last few minutes' answer.
    #[serde(default)]
    pub refresh: bool,
}

/// Preserve both endpoints for event selection. File discovery and cloud reads use a coarser clock.
#[derive(Clone, Copy)]
pub(crate) struct EventRange {
    pub start: chrono::DateTime<chrono::Utc>,
    pub end: chrono::DateTime<chrono::Utc>,
}

impl EventRange {
    pub fn search_bounds(self) -> (f64, f64) {
        let seconds = |instant: chrono::DateTime<chrono::Utc>| instant.timestamp_millis() as f64 / 1000.0;
        (seconds(self.start), seconds(self.end))
    }
}

impl EventsRequest {
    /// Candidate lookup bounds in epoch seconds at the comparison clock's millisecond precision.
    pub fn range(&self) -> Result<(f64, f64)> {
        Ok(self.event_range()?.search_bounds())
    }

    pub(crate) fn event_range(&self) -> Result<EventRange> {
        use chrono::SubsecRound;

        let parse = |field: &str, value: &Option<String>| {
            value
                .as_deref()
                .map(|value| {
                    culprit_model::parse_utc_instant(value).map_err(|_| {
                        Error::invalid(t!("engine.types.bad_timestamp", field = field, value = value))
                            .with_hint(t!("engine.types.timestamp_hint"))
                    })
                })
                .transpose()
        };
        let empty = || Error::invalid(t!("engine.types.empty_period"));
        let now = chrono::Utc::now();
        let end = parse("end", &self.end)?.map_or_else(|| now.trunc_subsecs(0), |end| end.min(now));
        let start = match parse("start", &self.start)? {
            Some(start) => start,
            None => {
                const DEFAULT_HOURS: f64 = 7.0 * 24.0;
                let hours = self.hours.filter(|h| *h > 0.0).unwrap_or(DEFAULT_HOURS);
                let elapsed = std::time::Duration::try_from_secs_f64(hours * 3600.0).map_err(|_| empty())?;
                let span = chrono::TimeDelta::from_std(elapsed).map_err(|_| empty())?;
                end.checked_sub_signed(span).ok_or_else(empty)?
            }
        };
        if start >= end {
            return Err(empty());
        }
        Ok(EventRange { start, end })
    }
}

/// What changed around a connection over a period.
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
pub struct EventLog {
    pub connection: String,
    pub start: String,
    pub end: String,
    pub events: Vec<culprit_core::ChangeEvent>,
    /// Why something is missing (cloud metrics unavailable, not signed in), and what the cloud didn't measure.
    #[ts(as = "Vec<String>")]
    pub notes: Vec<culprit_model::i18n::ReportText>,
}

/// What the UI and CLI send to save a connection. `input` is anything `connstr::parse` understands; explicit fields win over it.
#[derive(Deserialize, TS, Default)]
pub struct NewConnection {
    pub name: String,
    #[ts(as = "String")]
    pub input: Secret,
    pub environment: Environment,
    pub engine: Option<EngineId>,
    pub database: Option<String>,
    pub user: Option<String>,
    #[ts(as = "Option<String>")]
    pub password: Option<Secret>,
    /// Read the password from this environment variable at connect time instead of storing it.
    pub password_env: Option<String>,
    pub auth: Option<AuthKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ssh: Option<SshConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub security: Option<ConnectionSecurity>,
}

/// The non-secret result of parsing a pasted connection string, for live feedback while typing.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct ParsedConnection {
    pub engine: Option<EngineId>,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub user: Option<String>,
    pub auth: AuthKind,
    pub has_password: bool,
    pub display: String,
    pub suggested_name: String,
    pub environment: Environment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub security: Option<ConnectionSecurityInfo>,
    /// Option key names recognized without effect and not stored (names only, never values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub options_not_imported: Vec<String>,
}

/// Editable metadata. Endpoints, credentials, SSH routes and report ownership are retained.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct ConnectionSettings {
    pub environment: Environment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub security: Option<ConnectionSecurity>,
}

#[cfg(test)]
mod auth_bindings {
    use serde::Serialize;
    use ts_rs::TS;

    /// What the person needs to finish a device-code sign-in.
    #[derive(Serialize, TS)]
    pub(super) struct DeviceCodePrompt {
        pub user_code: String,
        pub verification_uri: String,
        /// The identity provider's instructions, e.g. "To sign in, use a web browser to open the page … and enter the code …".
        pub message: String,
        #[ts(type = "number")]
        pub expires_in_secs: u64,
    }

    /// Device-code sign-in progress, for whoever shows it (the CLI prints, the app opens a dialog).
    #[derive(Serialize, TS)]
    #[serde(tag = "state", rename_all = "lowercase")]
    pub(super) enum SignInEvent {
        Code { prompt: DeviceCodePrompt },
        Done,
        Failed { message: String },
    }

    impl From<culprit_auth::DeviceCodePrompt> for DeviceCodePrompt {
        fn from(value: culprit_auth::DeviceCodePrompt) -> Self {
            let culprit_auth::DeviceCodePrompt { user_code, verification_uri, message, expires_in_secs } = value;
            Self { user_code, verification_uri, message, expires_in_secs }
        }
    }

    impl From<culprit_auth::SignInEvent> for SignInEvent {
        fn from(value: culprit_auth::SignInEvent) -> Self {
            match value {
                culprit_auth::SignInEvent::Code { prompt } => Self::Code { prompt: prompt.into() },
                culprit_auth::SignInEvent::Done => Self::Done,
                culprit_auth::SignInEvent::Failed { message } => Self::Failed { message },
            }
        }
    }
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <ConnectionInfo as ts_rs::TS>::export(&config).unwrap();
        <ConnectionSaveWarning as ts_rs::TS>::export(&config).unwrap();
        <EventsRequest as ts_rs::TS>::export(&config).unwrap();
        <EventLog as ts_rs::TS>::export(&config).unwrap();
        <NewConnection as ts_rs::TS>::export(&config).unwrap();
        <ParsedConnection as ts_rs::TS>::export(&config).unwrap();
        <ConnectionSettings as ts_rs::TS>::export(&config).unwrap();
        <auth_bindings::DeviceCodePrompt as ts_rs::TS>::export(&config).unwrap();
        <auth_bindings::SignInEvent as ts_rs::TS>::export(&config).unwrap();
        <crate::NativeLogFormat as ts_rs::TS>::export(&config).unwrap();
        <crate::NativeLogArtifact as ts_rs::TS>::export(&config).unwrap();
        <crate::NativeLogAnalysis as ts_rs::TS>::export(&config).unwrap();
        <crate::ImportedNativeEvents as ts_rs::TS>::export(&config).unwrap();
    }
}
