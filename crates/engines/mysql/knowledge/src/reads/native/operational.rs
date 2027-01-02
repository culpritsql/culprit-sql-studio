//! Server totals, InnoDB trouble and native I/O. Shared scope and reset uncertainty remain explicit.
use super::*;
use crate::operations as owner;
use crate::{
    connection_clients,
    innodb_transactions::{
        lists::{self, InnodbLists},
        read_views::{self, Answer, Asked},
    },
    reads::{Flavor, capture::recipes::rights, server_lists},
};
use culprit_model::{
    Counter, ErrorDetail, MeasurementScope, NativeIdentity, ObservationBounds, ResetMarker, SharedResourceIdentity,
    error::DeclaredRight,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    time::canonical_time,
};
use std::collections::BTreeMap;

pub mod connections;
mod innodb;
mod ownership;
pub use ownership::{claims_mysql_counter_set, counter_set_fits};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Status,
    /// Who has the connections when the counter says that somebody was refused.
    Clients,
    InnoDb,
    /// Who keeps the old row versions when there are more than the server's limit.
    ReadViews,
    Waits,
    Files,
    Tables,
    Transactions,
}

/// How a source is asked. Only those about sessions have more than the usual way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Usual,
    /// Without `performance_schema`, which is off or refused.
    WithoutInstruments,
    /// By the status text, because the list would hold up everybody.
    StatusText,
    /// The usual statement on the lists of `performance_schema`, because the server refuses its own. See
    /// `reads::server_lists`.
    OtherLists,
}

/// Why a statement has no answer that another one could still give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unanswered {
    Refused,
    LeftOut,
    /// The server can't show a statement that somebody runs, so it refuses its list.
    Unshown,
}
impl Kind {
    pub const fn source(self) -> &'static str {
        match self {
            Self::Status => owner::GLOBAL_STATUS,
            Self::Clients => connection_clients::SOURCE,
            Self::InnoDb => owner::INNODB_METRICS,
            Self::ReadViews => read_views::SOURCE,
            Self::Waits => owner::WAITS,
            Self::Files => owner::FILES,
            Self::Tables => owner::TABLE_IO,
            Self::Transactions => owner::TRANSACTIONS,
        }
    }
    pub fn requires_instrumentation(self) -> bool {
        matches!(self, Self::Waits | Self::Files | Self::Tables)
    }
    /// What a login needs for this one source.
    pub fn rights(self) -> &'static [DeclaredRight] {
        match self {
            Self::Status => rights::OPEN,
            Self::InnoDb | Self::ReadViews | Self::Transactions => rights::PROCESS,
            Self::Clients | Self::Waits | Self::Files | Self::Tables => rights::INSTRUMENTS,
        }
    }
    pub fn first_way(self, performance_schema: bool) -> Way {
        if self == Self::Clients && !performance_schema { Way::WithoutInstruments } else { Way::Usual }
    }
    /// How to ask again. `None` if this server has no other way.
    pub fn next_way(self, flavor: Flavor, last: Way, why: Unanswered) -> Option<Way> {
        match (self, last, why) {
            (Self::Clients | Self::ReadViews, Way::Usual, Unanswered::Refused) => Some(Way::WithoutInstruments),
            // MySQL's text leaves out whoever only reads.
            (Self::ReadViews, Way::Usual | Way::WithoutInstruments, Unanswered::LeftOut) => {
                (flavor == Flavor::Mariadb).then_some(Way::StatusText)
            }
            (Self::ReadViews | Self::Transactions, Way::Usual, Unanswered::Unshown) => Some(Way::OtherLists),
            _ => None,
        }
    }
    /// Every way in which a server like this can be asked, except [`Way::OtherLists`]: that follows from the usual one.
    pub fn ways(self, flavor: Flavor, version: &str) -> Vec<Way> {
        let lists_are_dear = InnodbLists::of(flavor, version) != InnodbLists::Cheap;
        match self {
            Self::Clients => vec![Way::Usual, Way::WithoutInstruments],
            Self::ReadViews if lists_are_dear && flavor == Flavor::Mariadb => {
                vec![Way::Usual, Way::WithoutInstruments, Way::StatusText]
            }
            Self::ReadViews => vec![Way::Usual, Way::WithoutInstruments],
            _ => vec![Way::Usual],
        }
    }
    /// Two of the lists have a row for each file or table. Both fit into one answer beside everything else, and the server
    /// sends those first that took the most time.
    pub fn most_rows(self) -> usize {
        if matches!(self, Self::Files | Self::Tables) { 4_000 } else { usize::MAX }
    }
    pub fn database_scoped(self) -> bool {
        matches!(self, Self::Tables)
    }
    fn measurement_scope(self) -> MeasurementScope {
        if self.database_scoped() { MeasurementScope::Database } else { MeasurementScope::Server }
    }
    pub fn query(self, flavor: Flavor, version: &str, limit: usize, way: Way) -> String {
        match self {
            Self::Status => owner::global_status_query(),
            Self::Clients => connection_clients::query(flavor, way == Way::Usual),
            _ if way == Way::OtherLists => {
                let usual = self.query(flavor, version, limit, Way::Usual);
                server_lists::instead_of(&usual).unwrap_or(usual)
            }
            Self::ReadViews => read_views::query(InnodbLists::of(flavor, version), way.of_views()),
            Self::InnoDb => owner::innodb_query(flavor, version, limit),
            Self::Waits => format!("{WAITS_QUERY} LIMIT {limit}"),
            Self::Files => format!("{FILES_QUERY} LIMIT {limit}"),
            // Preserve a text-protocol read for server-wide cleanup and the existing schema bind for table I/O.
            Self::Tables => owner::TABLE_IO_QUERY.replace("LIMIT ?", &format!("LIMIT {limit}")),
            Self::Transactions => owner::transactions_query(flavor, version, limit),
        }
    }
    /// The row that is kept of this one, and whether the server did without the list that has the others.
    pub fn answer(
        self,
        row: &Rec,
        database: &str,
        flavor: Flavor,
        member: Option<&SharedResourceIdentity>,
        way: Way,
    ) -> Result<(Option<NativeCounterSet>, bool)> {
        if self != Self::ReadViews {
            return Ok((Some(self.decode(row, database, flavor, member)?), false));
        }
        Ok(match read_views::answer(row, way.of_views())? {
            Answer::Holder(set) => (Some(*set), false),
            Answer::Nobody => (None, false),
            Answer::LeftOut => (None, true),
        })
    }
    pub fn decode(
        self,
        row: &Rec,
        database: &str,
        flavor: Flavor,
        member: Option<&SharedResourceIdentity>,
    ) -> Result<NativeCounterSet> {
        let scope = self.measurement_scope();
        let mut properties = BTreeMap::new();
        let mut counters = vec![];
        let id = match self {
            Self::Status => return owner::status_counter_set(row, member),
            Self::Clients => return connection_clients::counter_set(row),
            // It has a row only with a view, see `answer`.
            Self::ReadViews => return Err(invalid()),
            Self::InnoDb => return innodb::counter_point(row, flavor),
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
                // The read has its answer and lacks a part of it. That's no reason to ask this server less.
                let stopped = ErrorDetail::CollectionStopped(CollectionStop::RowLimit);
                lists::was_read(row, "id").map_err(|error| error.with_detail(stopped))?;
                let session_id = text(row, "session_id")?;
                let started = text(row, "started_without_offset")?;
                // `performance_schema` doesn't have these two.
                let read = |field| Ok::<_, culprit_model::Error>(row.unsigned(field)?.map(Counter::new));
                let measured = owner::TransactionRow {
                    id: integer(row, "id")?.to_string(),
                    session_id: Some(Counter::new(session_id.parse().map_err(|_| invalid())?)),
                    state: text(row, "state")?,
                    isolation_level: Some(text(row, "isolation_level")?),
                    age_ms: row.unsigned("age_ms")?.map(Counter::new),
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
        validated_counter_set(identity, scope, counters, properties)
    }
}

impl Way {
    fn of_views(self) -> Asked {
        match self {
            Self::Usual | Self::OtherLists => Asked::List { with_application: true },
            Self::WithoutInstruments => Asked::List { with_application: false },
            Self::StatusText => Asked::Text,
        }
    }
}

fn validated_counter_set(
    identity: NativeIdentity,
    scope: MeasurementScope,
    counters: Vec<NativeCounterSample>,
    properties: BTreeMap<String, String>,
) -> Result<NativeCounterSet> {
    let set = NativeCounterSet { ratios: Vec::new(), ratio_gaps: Vec::new(), identity, scope, counters, properties };
    set.is_valid().then_some(set).ok_or_else(invalid)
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
pub use crate::operations::{FILES_QUERY, WAITS_QUERY};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::Value;

    /// The names of the applications are in an instrument. A server that keeps none, or a login that may not read it, still
    /// says who has the connections.
    #[test]
    fn the_list_of_the_clients_asks_for_applications_only_where_the_server_can_tell_them() {
        for (flavor, version) in [(Flavor::Mysql, "8.4.6"), (Flavor::Mariadb, "11.8.9-MariaDB")] {
            for (way, asks) in [(Way::Usual, true), (Way::WithoutInstruments, false)] {
                let sql = Kind::Clients.query(flavor, version, 10, way);
                assert_eq!(sql.contains("session_connect_attrs"), asks, "{version}: {sql}");
            }
        }
    }

    #[test]
    fn a_transaction_without_a_known_age_keeps_everything_else() {
        let row = |age| {
            Rec::from_values(vec![
                ("id", Value::from("421")),
                ("session_id", Value::from("42")),
                ("state", Value::from("RUNNING")),
                ("isolation_level", Value::from("REPEATABLE READ")),
                ("started_without_offset", Value::from("2026-10-25T02:30:00")),
                ("age_ms", age),
                ("rows_locked", Value::UInt(3)),
                ("rows_modified", Value::UInt(1)),
            ])
        };
        let read = |age| Kind::Transactions.decode(&row(age), "shop", Flavor::Mysql, None).unwrap();
        let keys = |set: &NativeCounterSet| set.counters.iter().map(|c| c.key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&read(Value::Int(1_500))), ["age_ms", "rows_locked", "rows_modified"]);
        let unknown = read(Value::Null);
        assert_eq!(keys(&unknown), ["rows_locked", "rows_modified"]);
        assert_eq!(unknown.identity, read(Value::Int(1_500)).identity);
    }
}
