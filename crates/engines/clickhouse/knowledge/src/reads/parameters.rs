use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use culprit_model::time::{Clock, parse_clock};
use culprit_model::{DatabaseIdentity, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::invalid_response;
use crate::evidence::clickhouse_profile_events;

/// What ClickHouse says of something that has no UUID.
const NO_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// Values bound by the native session. No value is interpolated into a SQL statement.
pub type Parameters = Vec<(&'static str, String)>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub node: String,
    pub database: String,
    pub database_uuid: String,
    pub server_uuid: String,
    /// The UUID of `system.processes`. The server makes this table itself, with a new UUID at each start. So another one says
    /// that it was started again, and it says nothing else. `None` if the login may not read the table.
    pub server_run: Option<String>,
    pub uptime_s: u32,
    pub version: String,
    pub observed_at: String,
    pub timezone: String,
}

impl Identity {
    pub fn supported_profile(&self) -> bool {
        self.version.split('.').next().is_some_and(|version| version.parse::<u32>().is_ok())
            && culprit_model::version_at_least(&self.version, [23, 8, 0])
    }

    pub fn clock(&self) -> Result<DateTime<Utc>> {
        parse_utc(&self.observed_at)
    }

    pub fn target(&self, host: &str, port: u16) -> DatabaseIdentity {
        let mut target = DatabaseIdentity::server(
            culprit_clickhouse_portable::ID,
            &self.database,
            host,
            port,
            Some(self.node.clone()),
        );
        target.incarnation = (self.database_uuid != NO_UUID).then(|| self.database_uuid.clone());
        target
    }

    pub(crate) fn run(&self) -> Option<&str> {
        self.server_run.as_deref().filter(|run| *run != NO_UUID)
    }

    pub fn node_identity(&self) -> SharedResourceIdentity {
        SharedResourceIdentity {
            engine: culprit_clickhouse_portable::ID,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("clickhouse-server"),
            native: NativeIdentity::new(&self.server_uuid).qualified("node", &self.node),
        }
    }
}

/// ClickHouse prints a `DateTime64(6, 'UTC')` without its zone, and these reads ask for no other.
pub fn parse_utc(value: &str) -> Result<DateTime<Utc>> {
    parse_clock(value).map(Clock::read_as_utc).ok_or_else(invalid_response)
}

pub fn instant(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub fn parameter(value: DateTime<Utc>) -> String {
    value.format("%Y-%m-%d %H:%M:%S%.6f").to_string()
}

#[derive(Clone)]
pub struct Window {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}
impl Window {
    pub fn ending(end: DateTime<Utc>, minutes: u32) -> Result<Self> {
        let minutes = culprit_model::window::WindowMinutes::checked(minutes)?.minutes();
        let start = end.checked_sub_signed(TimeDelta::minutes(i64::from(minutes))).ok_or_else(invalid_response)?;
        Ok(Self { start, end })
    }

    pub fn parameters(&self, rows: u32) -> Parameters {
        self.ends().into_iter().chain([("row_limit", rows.to_string())]).collect()
    }

    pub(super) fn ends(&self) -> [(&'static str, String); 2] {
        [("since", parameter(self.start)), ("until", parameter(self.end))]
    }
}

pub fn profile_events() -> (&'static str, String) {
    ("profile_events", clickhouse_profile_events().collect::<Vec<_>>().join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_ending_refuses_zero_and_above_ceiling_minutes_without_clamping() {
        let now = parse_utc("2026-10-15 12:00:00.000000").unwrap();
        for invalid_minutes in [0, culprit_model::window::MAX_WINDOW_MINUTES + 1] {
            let err = Window::ending(now, invalid_minutes)
                .err()
                .expect("out-of-range window minutes must be refused without clamping");
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "minutes={invalid_minutes}");
        }
    }
}
