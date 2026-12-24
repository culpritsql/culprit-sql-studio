//! Portable scan fields and the PostgreSQL originals known before host plan composition.
pub mod pressure;
use culprit_model::catalog::IndexUsageScope;
use std::collections::BTreeMap;

use culprit_model::{
    DatabaseLocation, Result, SnapshotBase,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, StatisticsInfo, TableStat},
    events::EventTable,
    resources::{OperationalCounter, SequenceCapacity},
};
use culprit_protocol::CollectionStop;

use crate::{maintenance::FreezeAge, settings::cohort::PostgresSettingsRead, timescale::HypertableStorage};

#[derive(Default)]
pub struct ScanCatalog {
    pub tables: Vec<TableStat>,
    pub indexes: Vec<IndexStat>,
    pub columns: Vec<ColumnInfo>,
    pub foreign_keys: Vec<ForeignKey>,
    pub statistics: Vec<StatisticsInfo>,
    pub constraints: Vec<ConstraintIssue>,
    pub hypertables: BTreeMap<(String, String), HypertableStorage>,
}

#[derive(Default)]
pub struct ScanOperations {
    pub freeze_ages: Vec<FreezeAge>,
    pub counters: Vec<OperationalCounter>,
    pub sequences: Vec<SequenceCapacity>,
    /// Extension filtering publishes the remaining ages after the other operational points.
    pub timescale_filtered: bool,
}

pub struct PostgresAcquisition(PostgresScanParts);

pub struct PostgresScanParts {
    pub base: SnapshotBase,
    pub hypertables: BTreeMap<(String, String), HypertableStorage>,
    pub settings: Option<Box<PostgresSettingsRead>>,
    pub operations: ScanOperations,
}

impl PostgresAcquisition {
    /// Index counters describe the connected member, even when other members serve reads.
    pub const INDEX_USAGE_SCOPE: IndexUsageScope = IndexUsageScope::ConnectedMember;

    pub fn new(
        base: SnapshotBase,
        hypertables: BTreeMap<(String, String), HypertableStorage>,
        settings: Option<Box<PostgresSettingsRead>>,
        operations: ScanOperations,
    ) -> Result<Self> {
        let fields = base.fields();
        let identity = fields.identity.as_ref().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if fields.server.engine != culprit_postgres_portable::ID
            || fields.workload.is_some()
            || !matches!(identity.location, DatabaseLocation::Server { .. })
            || hypertables.keys().any(|(schema, name)| {
                !fields.tables.iter().any(|row| row.schema == *schema && row.name == *name && row.storage.is_some())
            })
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(Self(PostgresScanParts { base, hypertables, settings, operations }))
    }

    pub fn with_coverage(mut self, coverage: culprit_model::Coverage) -> Result<Self> {
        self.0.base = SnapshotBase::assemble(self.0.base.into_fields(), coverage)?;
        Ok(self)
    }
    pub fn base(&self) -> &SnapshotBase {
        &self.0.base
    }

    pub fn into_parts(self) -> PostgresScanParts {
        self.0
    }
}

use culprit_model::{
    t,
    waits::{WaitClass, WaitStat},
};

/// Native per-statement I/O totals. PostgreSQL accumulates parallel workers' BufferUsage timers in the leader:
/// https://github.com/postgres/postgres/blob/REL_18_STABLE/src/backend/executor/instrument.c#L201-L227
/// These timers can overlap elapsed execution, so subtraction cannot establish CPU, locks or an untimed residual.
/// Shared WAL writer/commit timings have their own scope and are not included here.
pub fn statement_io_waits(statements_io_ms: f64) -> Vec<WaitStat> {
    if !statements_io_ms.is_finite() || statements_io_ms <= 0.0 {
        return Vec::new();
    }
    vec![WaitStat {
        mechanism: None,
        category: Some(WaitClass::Io),
        wait_type: Some(t!("provider.postgres.wait.data_files")),
        wait_ms: Some(statements_io_ms),
        tasks: None,
    }]
}

pub const SHARED_MEMORY_ALLOCATIONS: &str = "shared memory allocations";

/// The provider retains both selected and historical plans in the PostgreSQL format through settlement.
pub type PostgresWorkload = culprit_model::workload::Workload<crate::plan_capture::PostgresPlan>;
pub type PostgresStatement = culprit_model::workload::QueryStat<crate::plan_capture::PostgresPlan>;

/// PostgreSQL timestamps from the configuration reload and index commit records.
pub enum CatalogChange {
    ConfigurationReloaded {
        at: String,
    },
    IndexCreated {
        at: String,
        table: EventTable,
        index: String,
    },
    /// When indexes were created couldn't be read.
    IndexesUnread {
        since: String,
        reason: culprit_model::i18n::Message,
    },
}

impl CatalogChange {
    pub fn subject(&self) -> String {
        match self {
            Self::ConfigurationReloaded { .. } => "reload".into(),
            Self::IndexCreated { table, index, .. } => table.object_subject(index),
            Self::IndexesUnread { .. } => "indexes".into(),
        }
    }

    pub fn title(&self) -> culprit_model::i18n::Message {
        match self {
            Self::ConfigurationReloaded { .. } => culprit_model::message!("provider.postgres.change.reload"),
            Self::IndexCreated { table, index, .. } => {
                culprit_model::message!("provider.postgres.change.index", index = index, table = table.qualified())
            }
            Self::IndexesUnread { .. } => culprit_model::message!("provider.postgres.change.indexes_unread"),
        }
    }

    pub fn detail(&self) -> Option<culprit_model::i18n::Message> {
        match self {
            Self::ConfigurationReloaded { .. } => {
                Some(culprit_model::message!("provider.postgres.change.reload_detail"))
            }
            Self::IndexCreated { .. } => None,
            Self::IndexesUnread { reason, .. } => Some(reason.clone()),
        }
    }

    pub fn into_event(self) -> culprit_model::catalog::CatalogChangeEvent {
        use culprit_model::catalog::{CatalogChangeEvent, CatalogEventAction, CatalogEventKind};
        let subject = self.subject();
        let title = self.title();
        let detail = self.detail();
        match self {
            Self::ConfigurationReloaded { at } => CatalogChangeEvent {
                kind: CatalogEventKind::Setting,
                action: Some(CatalogEventAction::Changed),
                subject,
                at,
                title,
                detail,
                table: None,
                object: None,
            },
            Self::IndexCreated { at, table, index } => CatalogChangeEvent {
                kind: CatalogEventKind::Index,
                action: Some(CatalogEventAction::Created),
                subject,
                at,
                title,
                detail,
                table: Some(table),
                object: Some(index),
            },
            Self::IndexesUnread { since, reason } => CatalogChangeEvent::unread(&subject, since, title, reason),
        }
    }
}

pub struct PostgresScan {
    pub input: PostgresAcquisition,
    pub workload: Option<PostgresWorkload>,
    pub pressure: Option<pressure::PressureReads>,
    pub unencrypted_sessions: Option<u64>,
    pub jobs: Option<crate::timescale::jobs::acquisition::SettledJobs>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_change_declares_subject_title_and_detail() {
        let reload = CatalogChange::ConfigurationReloaded { at: "2026-01-01T00:00:00Z".into() };
        assert_eq!(reload.subject(), "reload");
        assert_eq!(reload.title(), culprit_model::message!("provider.postgres.change.reload"));
        assert!(reload.detail().is_some());

        let index = CatalogChange::IndexCreated {
            at: "2026-01-01T00:00:00Z".into(),
            table: EventTable::new("public", "orders"),
            index: "idx_orders_date".into(),
        };
        assert_eq!(index.subject(), "public.orders.idx_orders_date");
        assert_eq!(
            index.title(),
            culprit_model::message!(
                "provider.postgres.change.index",
                index = "idx_orders_date",
                table = "public.orders"
            )
        );
        assert!(index.detail().is_none());

        use culprit_model::catalog::{CatalogEventAction, CatalogEventKind};
        let reload_event = reload.into_event();
        assert_eq!(reload_event.kind, CatalogEventKind::Setting);
        assert_eq!(reload_event.action, Some(CatalogEventAction::Changed));
        assert_eq!(reload_event.subject, "reload");
        assert_eq!(reload_event.at, "2026-01-01T00:00:00Z");
        assert_eq!(reload_event.table, None);
        assert_eq!(reload_event.object, None);
        assert!(reload_event.detail.is_some());

        let index_event = index.into_event();
        assert_eq!(index_event.kind, CatalogEventKind::Index);
        assert_eq!(index_event.action, Some(CatalogEventAction::Created));
        assert_eq!(index_event.subject, "public.orders.idx_orders_date");
        assert_eq!(index_event.at, "2026-01-01T00:00:00Z");
        assert_eq!(index_event.table, Some(EventTable::new("public", "orders")));
        assert_eq!(index_event.object.as_deref(), Some("idx_orders_date"));
        assert!(index_event.detail.is_none());
    }
}
