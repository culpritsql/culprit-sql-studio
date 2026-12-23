use culprit_model::{Capability, UtcInstant, workload::LoggedFailure};
use culprit_sqlite_knowledge::{file::SqliteFileHealth, reads::WAL_FILE};

use super::{draft, fixture};
use crate::{SnapshotDraft, source_id};

pub(super) fn on_a_full_disk() -> SnapshotDraft {
    let fixture =
        fixture(&culprit_sqlite_portable::PROFILE).with(|fields| fields.server.capabilities.push(Capability::QueryLog));
    let mut scan = draft(fixture, &[WAL_FILE, source_id::QUERY_LOG]);
    let health = SqliteFileHealth { wal_bytes: Some(400_000_000.0), before: None };
    crate::facts::sqlite::set_file_health(&mut scan, Some(health)).unwrap();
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
