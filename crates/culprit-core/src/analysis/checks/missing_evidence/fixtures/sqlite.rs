use culprit_model::{Capability, UtcInstant, workload::LoggedFailure};
use culprit_sqlite_knowledge::{evidence::SqliteFact, file::SqliteFileHealth, reads::WAL_FILE};

use super::{draft, fixture};
use crate::{SnapshotDraft, source_id};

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
