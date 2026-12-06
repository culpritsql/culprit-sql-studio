//! Server totals, InnoDB trouble and native I/O. Shared scope and reset uncertainty remain explicit.
use super::*;
use crate::connect::Flavor;
use culprit_core::{MeasurementScope, ResetMarker, telemetry::*};
use culprit_model::Counter;
use culprit_mysql_knowledge::{
    operations as owner,
    reads::{self, DeclaredRead, Read},
};
use std::collections::BTreeMap;

pub(crate) mod connections;
mod innodb;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    Status,
    InnoDb,
    Waits,
    Files,
    Tables,
    Transactions,
}
pub(crate) const ALL: &[Kind] = &[Kind::Status, Kind::InnoDb, Kind::Waits, Kind::Files, Kind::Tables];
impl Kind {
    pub(crate) fn dataset(self) -> SnapshotDataset {
        if matches!(self, Self::Transactions) { SnapshotDataset::Cleanup } else { SnapshotDataset::Operational }
    }
    pub(crate) fn declaration(self) -> Read {
        match self {
            Self::Status => reads::Status::READ,
            Self::InnoDb => reads::InnoDbMetrics::READ,
            Self::Waits => reads::Waits::READ,
            Self::Files => reads::FileIo::READ,
            Self::Tables => reads::TableIo::READ,
            Self::Transactions => reads::OpenTransactions::READ,
        }
    }

    pub(crate) fn source(self) -> &'static str {
        self.declaration().source
    }
    pub(crate) fn requires_instrumentation(self) -> bool {
        matches!(self.declaration().availability, reads::AvailabilityRule::Instrumented)
    }
    pub(crate) fn database_scoped(self) -> bool {
        self.declaration().scope == reads::Scope::Database
    }
    pub(crate) fn query(self, flavor: Flavor, version: &str, limit: usize) -> String {
        match self {
            Self::Status => owner::global_status_query(),
            Self::InnoDb => owner::innodb_query(flavor, version, limit),
            Self::Waits => format!("{WAITS_QUERY} LIMIT {limit}"),
            Self::Files => format!("{FILES_QUERY} LIMIT {limit}"),
            // Preserve a text-protocol read for server-wide cleanup and the existing schema bind for table I/O.
            Self::Tables => owner::TABLE_IO_QUERY.replace("LIMIT ?", &format!("LIMIT {limit}")),
            Self::Transactions => owner::TRANSACTIONS_QUERY.replace("LIMIT ?", &format!("LIMIT {limit}")),
        }
    }
    pub(crate) fn decode(
        self,
        row: &Rec,
        database: &str,
        flavor: Flavor,
        member: Option<&SharedResourceIdentity>,
    ) -> Result<TelemetryRecord> {
        let scope = if self.database_scoped() { MeasurementScope::Database } else { MeasurementScope::Server };
        let mut properties = BTreeMap::new();
        let mut counters = vec![];
        let id = match self {
            Self::Status => return status_observation(row, member).map(TelemetryRecord::Operational),
            Self::InnoDb => return innodb::observation(row, flavor).map(TelemetryRecord::Operational),
            Self::Waits => {
                let timed = row.native_text("timed")?;
                let measured = owner::WaitRow {
                    event: text(row, "event")?,
                    tasks: Counter::new(integer(row, "tasks")?),
                    timed: timed.as_deref().map(|value| value == "YES"),
                    wait_ps: if timed.as_deref() == Some("YES") {
                        Some(Counter::new(integer(row, "wait_ps")?))
                    } else {
                        None
                    },
                };
                if !measured.is_valid() {
                    return Err(invalid());
                }
                properties.insert("timed".into(), timed.unwrap_or_else(|| "unknown".into()));
                counters.push(counter(
                    "tasks",
                    measured.tasks.get(),
                    CounterUnit::Count,
                    CounterNature::Cumulative,
                    self.source(),
                    scope,
                ));
                if let Some(value) = measured.measured_time() {
                    counters.push(counter(
                        "wait-time",
                        value.get(),
                        CounterUnit::Picoseconds,
                        CounterNature::Cumulative,
                        self.source(),
                        scope,
                    ));
                }
                measured.event
            }
            Self::Files => {
                let measured = owner::FileIoRow {
                    file: text(row, "file_name")?,
                    event: text(row, "event_name")?,
                    read_count: Counter::new(integer(row, "read_count")?),
                    write_count: Counter::new(integer(row, "write_count")?),
                    read_bytes: Some(Counter::new(integer(row, "read_bytes")?)),
                    write_bytes: Some(Counter::new(integer(row, "write_bytes")?)),
                    read_ps: Some(Counter::new(integer(row, "read_ps")?)),
                    write_ps: Some(Counter::new(integer(row, "write_ps")?)),
                };
                properties.insert("event_name".into(), measured.event);
                for (name, value, unit) in [
                    ("read_count", Some(measured.read_count), CounterUnit::Count),
                    ("write_count", Some(measured.write_count), CounterUnit::Count),
                    ("read_bytes", measured.read_bytes, CounterUnit::Bytes),
                    ("write_bytes", measured.write_bytes, CounterUnit::Bytes),
                    (
                        "read_ps",
                        measured.read_ps.filter(|v| v.get() > 0 || measured.read_count.get() == 0),
                        CounterUnit::Picoseconds,
                    ),
                    (
                        "write_ps",
                        measured.write_ps.filter(|v| v.get() > 0 || measured.write_count.get() == 0),
                        CounterUnit::Picoseconds,
                    ),
                ] {
                    if let Some(value) = value {
                        counters.push(counter(
                            name,
                            value.get(),
                            unit,
                            CounterNature::Cumulative,
                            self.source(),
                            scope,
                        ));
                    }
                }
                measured.file
            }
            Self::Tables => {
                let read = |field| integer(row, field).map(Counter::new).map(Some);
                let measured = owner::TableIoRow {
                    table: text(row, "name")?,
                    fetches: read("fetches")?,
                    inserts: read("inserts")?,
                    updates: read("updates")?,
                    deletes: read("deletes")?,
                };
                for (name, value) in [
                    ("fetches", measured.fetches),
                    ("inserts", measured.inserts),
                    ("updates", measured.updates),
                    ("deletes", measured.deletes),
                ] {
                    if let Some(value) = value {
                        counters.push(counter(
                            name,
                            value.get(),
                            CounterUnit::Count,
                            CounterNature::Cumulative,
                            self.source(),
                            scope,
                        ));
                    }
                }
                measured.table
            }
            Self::Transactions => {
                let session_id = text(row, "session_id")?;
                let started = text(row, "started_without_offset")?;
                let read = |field| integer(row, field).map(Counter::new).map(Some);
                let measured = owner::TransactionRow {
                    id: integer(row, "id")?.to_string(),
                    session_id: Some(Counter::new(session_id.parse().map_err(|_| invalid())?)),
                    state: text(row, "state")?,
                    isolation_level: Some(text(row, "isolation_level")?),
                    age_ms: read("age_ms")?,
                    rows_locked: read("rows_locked")?,
                    rows_modified: read("rows_modified")?,
                };
                properties.insert("session_id".into(), session_id.clone());
                properties.insert("state".into(), measured.state);
                properties.insert("isolation_level".into(), measured.isolation_level.ok_or_else(invalid)?);
                properties.insert("started_without_offset".into(), started.clone());
                for (name, value, unit) in [
                    ("age_ms", measured.age_ms, CounterUnit::Milliseconds),
                    ("rows_locked", measured.rows_locked, CounterUnit::Count),
                    ("rows_modified", measured.rows_modified, CounterUnit::Count),
                ] {
                    if let Some(value) = value {
                        counters.push(counter(name, value.get(), unit, CounterNature::Gauge, self.source(), scope));
                    }
                }
                format!("{}:{session_id}:{started}", measured.id)
            }
        };
        let mut identity = NativeIdentity::new(id);
        if self.database_scoped() {
            identity = identity.qualified("schema", database);
        }
        observation(self, identity, scope, counters, properties).map(TelemetryRecord::Operational)
    }
}

fn status_observation(row: &Rec, member: Option<&SharedResourceIdentity>) -> Result<culprit_core::Observation> {
    let set = status_counter_set(row, member)?;
    Ok(culprit_core::Observation::sample(
        Kind::Status.source(),
        set.key()?,
        culprit_core::ObservationBody::CounterSet(Box::new(set)),
    ))
}

fn status_counter_set(row: &Rec, member: Option<&SharedResourceIdentity>) -> Result<NativeCounterSet> {
    let (name, spec, value) = owner::decode_status(row)?;
    let scope = MeasurementScope::Server;
    let counters = value
        .map(|value| {
            counter(
                spec.name,
                value.get(),
                counter_unit(spec.unit),
                counter_nature(spec.nature),
                Kind::Status.source(),
                scope,
            )
        })
        .into_iter()
        .collect();
    let mut properties = BTreeMap::new();
    if let Some(member) =
        member.filter(|_| matches!(spec.name, "Connection_errors_max_connections" | "Uptime_since_flush_status"))
    {
        properties.insert("counter_member".into(), member.telemetry_id()?);
    }
    let set = NativeCounterSet {
        identity: NativeIdentity::new(name),
        scope,
        counters,
        properties,
        ratios: vec![],
        ratio_gaps: vec![],
    };
    set.is_valid().then_some(set).ok_or_else(invalid)
}

fn observation(
    kind: Kind,
    identity: NativeIdentity,
    scope: MeasurementScope,
    counters: Vec<NativeCounterSample>,
    properties: BTreeMap<String, String>,
) -> Result<culprit_core::Observation> {
    let set = NativeCounterSet { ratios: Vec::new(), ratio_gaps: Vec::new(), identity, scope, counters, properties };
    if !set.is_valid() {
        return Err(invalid());
    }
    Ok(culprit_core::Observation::sample(
        kind.source(),
        set.key()?,
        culprit_core::ObservationBody::CounterSet(Box::new(set)),
    ))
}

fn counter(
    name: &str,
    value: u64,
    unit: CounterUnit,
    nature: CounterNature,
    source: &str,
    scope: MeasurementScope,
) -> NativeCounterSample {
    NativeCounterSample {
        nature,
        reset: ResetMarker::Unknown,
        ..NativeCounterSample::gauge(name, value, unit, scope, source, name)
    }
}
fn counter_unit(unit: owner::CounterUnit) -> CounterUnit {
    match unit {
        owner::CounterUnit::Seconds => CounterUnit::Seconds,
        owner::CounterUnit::Milliseconds => CounterUnit::Milliseconds,
        owner::CounterUnit::Picoseconds => CounterUnit::Picoseconds,
        owner::CounterUnit::Bytes => CounterUnit::Bytes,
        owner::CounterUnit::Count => CounterUnit::Count,
    }
}

fn counter_nature(nature: owner::CounterNature) -> CounterNature {
    match nature {
        owner::CounterNature::Gauge => CounterNature::Gauge,
        owner::CounterNature::Cumulative => CounterNature::Cumulative,
    }
}

pub(crate) use culprit_mysql_knowledge::operations::{FILES_QUERY, WAITS_QUERY};
