use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use culprit_check_kit::incident_limit::FailureLimit;
use culprit_model::time::{Clock, parse_clock};
use culprit_model::{DatabaseIdentity, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionBudget, CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{IDENTITY_READS, Read, WorkerPoolRead, invalid_response, source_id};
use crate::evidence::{
    CLICKHOUSE_RECENT_WINDOW, CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR,
    CLICKHOUSE_REGRESSION_MIN_RUNS, CLICKHOUSE_SLOW_VIEW_MS, CLICKHOUSE_WORKER_POOL_MINUTES, ClickHousePressureEvent,
    MIN_PRESSURE_EXECUTION_MS, clickhouse_profile_events,
};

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
        target.incarnation =
            (self.database_uuid != "00000000-0000-0000-0000-000000000000").then(|| self.database_uuid.clone());
        target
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
        vec![("since", parameter(self.start)), ("until", parameter(self.end)), ("row_limit", rows.to_string())]
    }
}

pub fn profile_events() -> (&'static str, String) {
    ("profile_events", clickhouse_profile_events().collect::<Vec<_>>().join(","))
}

impl Read {
    /// What a health read looks at when somebody asks for `window`. These two look no further back in a longer scan.
    pub(super) fn health_window(&self, window: &Window) -> Window {
        window.at_most(match self.source.name {
            source_id::CLICKHOUSE_EXECUTION_PRESSURE | source_id::CLICKHOUSE_DISTRIBUTED_REGRESSIONS => {
                CLICKHOUSE_RECENT_WINDOW
            }
            _ => TimeDelta::MAX,
        })
    }

    /// Bind the native snapshot windows and the existing per-read counter filters.
    /// The extra row is a truncation sentinel and is never published.
    pub(super) fn health_parameters(&self, window: &Window, rows: u32) -> Parameters {
        let mut params = window.parameters(rows.min(self.row_limit) + 1);
        match self.source.name {
            source_id::CLICKHOUSE_VIEW_EVENTS => params.push(("slow_ms", CLICKHOUSE_SLOW_VIEW_MS.to_string())),
            source_id::CLICKHOUSE_EXECUTION_PRESSURE => {
                let events = ClickHousePressureEvent::ALL;
                params.extend([
                    ("pressure_events", events.iter().map(|event| event.native_name()).collect::<Vec<_>>().join(",")),
                    (
                        "pressure_minima",
                        events.iter().map(|event| event.minimum().to_string()).collect::<Vec<_>>().join(","),
                    ),
                    ("min_duration_ms", MIN_PRESSURE_EXECUTION_MS.to_string()),
                ]);
            }
            source_id::CLICKHOUSE_DISTRIBUTED_REGRESSIONS => params.extend([
                ("compared_since", parameter(window.start - window.length())),
                ("min_runs", CLICKHOUSE_REGRESSION_MIN_RUNS.to_string()),
                ("factor", CLICKHOUSE_REGRESSION_FACTOR.to_string()),
                ("delta_ms", CLICKHOUSE_REGRESSION_DELTA_MS.to_string()),
            ]),
            source_id::CLICKHOUSE_FAILURES => params.extend([
                profile_events(),
                ("least_failures", FailureLimit::STATEMENT.runs.to_string()),
                ("per_thousand", FailureLimit::STATEMENT.per_thousand.to_string()),
            ]),
            _ => {}
        }
        params
    }
}

pub enum WorkerPoolAdmission<'a> {
    Ready(WorkerPoolRead<'a>),
    Skipped(CollectionStop),
}

/// The shared worker-pool window must fit inside the current server lifetime. Budget refusals
/// precede reading the native clock, as on the original collector route.
pub fn worker_pool_admission<'a>(
    owner: &'a Identity,
    budget: &CollectionBudget,
    captured_rows: usize,
) -> Result<WorkerPoolAdmission<'a>> {
    if budget.max_queries < IDENTITY_READS + 2 {
        return Ok(WorkerPoolAdmission::Skipped(CollectionStop::QueryLimit));
    }
    if captured_rows >= budget.max_snapshot_rows as usize {
        return Ok(WorkerPoolAdmission::Skipped(CollectionStop::RowLimit));
    }
    let clock = owner.clock()?;
    let until_minute = clock.timestamp().div_euclid(60) * 60;
    let since = until_minute - CLICKHOUSE_WORKER_POOL_MINUTES as i64 * 60;
    if since < clock.timestamp() - i64::from(owner.uptime_s) + 1 {
        return Ok(WorkerPoolAdmission::Skipped(CollectionStop::SourceNotReady));
    }
    Ok(WorkerPoolAdmission::Ready(WorkerPoolRead {
        node: &owner.node,
        until_minute,
        parameters: vec![
            ("node", owner.node.clone()),
            ("server", owner.server_uuid.clone()),
            ("until", parameter(clock)),
            ("minutes", CLICKHOUSE_WORKER_POOL_MINUTES.to_string()),
        ],
    }))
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
