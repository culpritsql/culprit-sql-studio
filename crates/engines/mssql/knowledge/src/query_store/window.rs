//! Query Store membership, bounds and before/after authority from one native read session.
use super::{WindowVerification, page_server_reads, sql::MAX_INTERVALS};
use crate::{
    database_identity::{DatabaseAuthority, GovernanceProjection},
    resources::log_rates::ConfiguredLogRateLimits,
    row::{NativeRow, integer, invalid_data, optional_nonnegative_number, text},
    sql_parameter::SqlParameter,
};
use culprit_model::Result;
use culprit_mssql_portable::reports::page_reads::PageServerReadAvailability;
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition, wait_semantics::WaitCaptureState};
use std::collections::BTreeMap;

mod filter;
pub use crate::query_store::sql::IntervalFilter;
const MAX_INTERVAL_XML_BYTES: usize = MAX_INTERVALS * 256;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Interval {
    starts: String,
    ends: String,
}

#[derive(Clone)]
pub struct FrozenWindow {
    pub database: DatabaseAuthority,
    pub configured_log_rates: Result<Option<ConfiguredLogRateLimits>>,
    pub page_server_reads: PageServerReadAvailability,
    minutes: u32,
    clock: String,
    initial_clock: String,
    native_xml: String,
    intervals: BTreeMap<i64, Interval>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub hours: f64,
    pub capture: WaitCaptureState,
    waits_supported: bool,
    pub retained: bool,
}
impl FrozenWindow {
    pub fn decode(row: &NativeRow, minutes: u32, waits_supported: bool) -> Result<Self> {
        Self::decode_detail(row, minutes, waits_supported, GovernanceProjection::Identity)
    }
    pub fn decode_detail(
        row: &NativeRow,
        minutes: u32,
        waits_supported: bool,
        detail: GovernanceProjection,
    ) -> Result<Self> {
        let database = DatabaseAuthority::from_window(row)?;
        let configured_log_rates = if detail == GovernanceProjection::ConfiguredLogRates {
            database.configured_log_rates(row, "window_clock")
        } else {
            Ok(None)
        };
        let page_server_reads = page_server_reads::decode_availability(row)?;
        let clock = text(row, "window_clock")?;
        parse_time(&clock)?;
        let native_xml = text(row, "native_intervals")?;
        if native_xml.len() > MAX_INTERVAL_XML_BYTES {
            return Err(CollectionStop::RowLimit.error());
        }
        let intervals = culprit_mssql_portable::plan::xml::read(&native_xml, |document| {
            let document = document.map_err(|_| invalid_data())?;
            if document.root_element().tag_name().name() != "intervals" {
                return Err(invalid_data());
            }
            let mut intervals = BTreeMap::new();
            for node in document.root_element().children().filter(|node| node.is_element()) {
                if node.tag_name().name() != "interval" {
                    return Err(invalid_data());
                }
                let id = node
                    .attribute("id")
                    .ok_or_else(invalid_data)?
                    .parse::<i64>()
                    .ok()
                    .filter(|id| *id >= 0)
                    .ok_or_else(invalid_data)?;
                let starts = node.attribute("starts").ok_or_else(invalid_data)?;
                let ends = node.attribute("ends").ok_or_else(invalid_data)?;
                if parse_time(starts)? >= parse_time(ends)? || parse_time(starts)? > parse_time(&clock)? {
                    return Err(invalid_data());
                }
                if intervals.insert(id, Interval { starts: starts.into(), ends: ends.into() }).is_some() {
                    return Err(invalid_data());
                }
                if intervals.len() > MAX_INTERVALS {
                    return Err(CollectionStop::RowLimit.error());
                }
            }
            Ok(intervals)
        })?;
        let mut periods = intervals
            .values()
            .map(|interval| Ok((parse_time(&interval.starts)?, parse_time(&interval.ends)?)))
            .collect::<Result<Vec<_>>>()?;
        periods.sort_unstable();
        if periods.windows(2).any(|pair| pair[0].1 != pair[1].0) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let start = row.str("window_start");
        let end = row.str("window_end");
        let hours = optional_nonnegative_number(row, "window_hours")?;
        match (&start, &end, hours) {
            (Some(start), Some(end), Some(hours)) if !intervals.is_empty() => {
                let expected_start = periods.first().ok_or_else(invalid_data)?.0;
                let expected_end = periods.last().ok_or_else(invalid_data)?.1.min(parse_time(&clock)?);
                if parse_time(start)? != expected_start || parse_time(end)? != expected_end {
                    return Err(invalid_data());
                }
                let elapsed = parse_time(end)?
                    .signed_duration_since(parse_time(start)?)
                    .num_nanoseconds()
                    .ok_or_else(invalid_data)?;
                if elapsed < 0 || (hours - elapsed as f64 / 3_600_000_000_000.0).abs() > 1e-10 {
                    return Err(invalid_data());
                }
            }
            (None, None, None) if intervals.is_empty() => (),
            _ => return Err(invalid_data()),
        }
        let capture = if waits_supported { super::waits::capture_state(row)? } else { WaitCaptureState::Unavailable };
        let retained = match integer(row, "intervals_retained")? {
            0 => false,
            1 => true,
            _ => return Err(invalid_data()),
        };
        Ok(Self {
            database,
            configured_log_rates,
            page_server_reads,
            minutes,
            initial_clock: clock.clone(),
            clock,
            native_xml,
            intervals,
            start,
            end,
            hours: hours.unwrap_or(0.0),
            capture,
            waits_supported,
            retained,
        })
    }
    pub fn matches_request(&self, minutes: u32) -> bool {
        self.minutes == minutes
    }
    pub fn compilation_context(&self, host: &str, port: u16) -> Option<NativeReadContext> {
        if !self.retained {
            return None;
        }
        let context = NativeReadContext {
            target: self.database.identity(host, port).into(),
            partition: SourcePartition::Target,
            observed_from: self.initial_clock.clone(),
            observed_until: self.clock.clone(),
            database_writable: self.database.writable,
        };
        context.is_valid().then_some(context)
    }
    pub fn parameter(&self) -> SqlParameter {
        SqlParameter::Text(self.native_xml.clone())
    }
    pub fn waits_supported(&self) -> bool {
        self.waits_supported
    }
    pub fn verify(&mut self, row: &NativeRow) -> Result<WindowVerification> {
        let current = Self::decode(row, self.minutes, self.waits_supported)?;
        if self.database != current.database
            || self.page_server_reads != current.page_server_reads
            || self.intervals != current.intervals
            || parse_time(&current.clock)? < parse_time(&self.clock)?
        {
            self.invalidate_endpoint();
            return Ok(WindowVerification::RuntimePopulationChanged);
        }
        // Membership stays fixed while mutable open-interval counters can grow. The final native clock bounds
        // later-observed rows; it does not turn separately read runtime and waits into an atomic snapshot.
        let capture_changed = self.capture != current.capture;
        self.clock = current.clock;
        self.start = current.start;
        self.end = current.end;
        self.hours = current.hours;
        self.retained = current.retained;
        self.capture = current.capture;
        if !current.retained {
            self.invalidate_endpoint();
        }
        Ok(super::verify_window_state(current.retained, capture_changed))
    }
    pub fn invalidate_endpoint(&mut self) {
        self.end = None;
        self.hours = 0.0;
        self.retained = false;
    }
    pub fn interval_ids(&self) -> impl Iterator<Item = i64> + '_ {
        self.intervals.keys().copied()
    }
}

fn parse_time(value: &str) -> Result<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(value).map_err(|_| invalid_data())
}
