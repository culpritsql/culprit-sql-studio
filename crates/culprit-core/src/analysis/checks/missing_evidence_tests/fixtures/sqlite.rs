use culprit_model::{
    Capability, Counter, UtcInstant,
    workload::{LoggedFailure, RequestEvidence},
};
use culprit_sqlite_knowledge::{
    evidence::SqliteFact,
    file::SqliteFileHealth,
    reads::{READS, WAL_FILE},
    session::{FileSession, NativeRow, Session},
};
use rusqlite::{Connection, types::Value};

use super::{CheckedRead, draft, fixture};
use crate::{Observation, ObservationBody, SnapshotDraft, facts::EngineFact, source_id};

/// A file in memory. Only the examples of the reads are in there.
struct Example(Connection);

impl Session for Example {
    fn query(&mut self, sql: &str, parameters: &[&str]) -> culprit_model::Result<Vec<NativeRow>> {
        let mut statement = self.0.prepare(sql).unwrap();
        let width = statement.column_count();
        let text = |value| match value {
            Value::Null => None,
            Value::Integer(value) => Some(value.to_string()),
            Value::Real(value) => Some(value.to_string()),
            Value::Text(value) => Some(value),
            Value::Blob(_) => panic!("no read takes a BLOB: {sql}"),
        };
        let rows = statement.query_map(rusqlite::params_from_iter(parameters), |row| {
            (0..width).map(|column| row.get(column).map(text)).collect()
        });
        Ok(rows.unwrap().map(Result::unwrap).collect())
    }
}

impl FileSession for Example {
    fn wal_bytes(&self) -> culprit_model::Result<Counter> {
        Ok(Counter::new(0))
    }
}

pub(super) fn checked_reads() -> Vec<CheckedRead> {
    let checked = READS.iter().filter_map(|read| Some((read, read.checked?.source().name)));
    let read = checked.map(|(read, source)| {
        let mut file = Example(Connection::open_in_memory().unwrap());
        file.0.execute_batch(read.dataset.example()).unwrap();
        let seen = read.checked_rows(&mut file).unwrap().unwrap().into_iter();
        let rows = seen
            .map(|row| Observation::new(row.source, row.scope, ObservationBody::Engine(EngineFact::Sqlite(row.fact))));
        (source, rows.collect())
    });
    read.collect()
}

pub(super) fn on_a_full_disk() -> SnapshotDraft {
    let fixture = fixture(&culprit_sqlite_portable::PROFILE).with(|fields| {
        fields.server.capabilities.push(Capability::QueryLog);
        (fields.server.started_at, fields.pressure) = (None, None);
    });
    let mut scan = draft(fixture, &[WAL_FILE, source_id::QUERY_LOG]);
    let health = SqliteFileHealth { wal_bytes: Some(400_000_000.0), before: None };
    scan.set_own_fact(SqliteFact::FileHealth(Box::new(health)).into()).unwrap();
    scan.push_log_failure(LoggedFailure {
        query_id: "add-order".into(),
        statement: "INSERT INTO orders (total) VALUES (?)".into(),
        code: "SQLITE_FULL".into(),
        count: 12.0,
        first_at: None,
        last_at: Some(UtcInstant::parse("2026-10-11T11:59:00Z").unwrap()),
    });
    scan
}

/// Requests in an application log identify three requests that repeated the same lookup.
pub(super) fn with_repeated_requests() -> SnapshotDraft {
    let fixture = fixture(&culprit_sqlite_portable::PROFILE)
        .with(|fields| {
            fields.server.capabilities.push(Capability::QueryLog);
            (fields.server.started_at, fields.pressure) = (None, None);
        })
        .query("item", "SELECT name FROM items WHERE id = ?", |query| {
            query.requests =
                Some(RequestEvidence { requests: 10, repeated_requests: 3, most_calls: 10, sample_truncated: false });
        });
    draft(fixture, &[source_id::QUERY_LOG])
}
